#include "runtime/ClientDaemonHost.h"
#include "runtime/windows/WindowsRuntimeLauncher.h"
#include "runtime/windows/WindowsRuntimeSupervisor.h"
#include "app/ClientLifecycleComposition.h"
#include "client_runtime/windows/WindowsDpapiRuntimeStateStore.h"
#include "client_runtime/RuntimeOwnedStores.h"
#include "client_runtime/RuntimeKeyPool.h"
#include "app/SplitTunnelController.h"
#include "app/ResponsiveTunnelAgent.h"
#include "app/DesktopDiagnostics.h"
#include "profile/ClientStoragePaths.h"
#include "diagnostics/DiagnosticLog.h"
#include <QSettings>
#include "app/ClientAccounts.h"
#include "client_runtime/windows/WindowsRuntimeOwnerLease.h"
#include "control/windows/WindowsRuntimePipe.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QTimer>
#include <QUuid>
#include <array>
#include <chrono>
#include <cstdio>
#include <span>
#include <stdexcept>
#include <string>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace {
using namespace devour;
using namespace devour::runtime;
using namespace devour::control;
using namespace std::chrono_literals;

class WindowsDaemonChannel final:public DaemonChannel {
public:
    WindowsDaemonChannel(std::unique_ptr<WindowsRuntimePipe> pipe,std::shared_ptr<const AuthenticatedRuntimePeer> peer)
        :pipe_(std::move(pipe)),peer_(std::move(peer)) {}
    std::shared_ptr<const AuthenticatedRuntimePeer> peer() const override { return peer_; }
    DaemonRead read() override
    {
        if(!pipe_ || !pipe_->nativeHandle())return {DaemonRead::State::Closed,{}};
        std::array<unsigned char,4U> header{};
        DWORD copied{},available{};
        if(!PeekNamedPipe(reinterpret_cast<HANDLE>(pipe_->nativeHandle()),header.data(),
            static_cast<DWORD>(header.size()),&copied,&available,nullptr))return failed();
        if(available==0U) {
            if(partial_.isValid() && partial_.elapsed()>=2000)return failed();
            return {};
        }
        if(copied<4U)return awaitPartial();
        const auto size=(static_cast<std::uint32_t>(header[0])<<24U)|
            (static_cast<std::uint32_t>(header[1])<<16U)|(static_cast<std::uint32_t>(header[2])<<8U)|header[3];
        if(size==0U || size>MaximumControlFrameBytes)return failed();
        if(available<size+4U)return awaitPartial();
        partial_.invalidate();
        // Inspect only the transport length, never JSON. Preserve every payload
        // byte for ClientControlServer's strict A5 UTF-8/duplicate-key decoder.
        const auto payload=pipe_->readFrame(1ms);
        if(!payload)return failed();
        QByteArray framed(reinterpret_cast<const char*>(header.data()),static_cast<qsizetype>(header.size()));
        framed.append(reinterpret_cast<const char*>(payload->data()),static_cast<qsizetype>(payload->size()));
        return {DaemonRead::State::Data,std::move(framed)};
    }
    bool write(const QByteArray& frame) override
    {
        if(!pipe_ || frame.size()<5 || frame.size()>static_cast<qsizetype>(MaximumControlFrameBytes)+4)return false;
        std::uint32_t size{};
        for(qsizetype index=0;index<4;++index)size=(size<<8U)|static_cast<unsigned char>(frame[index]);
        if(size!=static_cast<std::uint32_t>(frame.size()-4))return false;
        return pipe_->writeFrame(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(frame.constData()+4),static_cast<std::size_t>(frame.size()-4)),1ms);
    }
    void close() noexcept override { if(pipe_)pipe_->close(); }
private:
    DaemonRead failed() { close();return {DaemonRead::State::Error,{}}; }
    DaemonRead awaitPartial()
    {
        if(!partial_.isValid())partial_.start();
        if(partial_.elapsed()>=2000)return failed();
        return {};
    }
    std::unique_ptr<WindowsRuntimePipe> pipe_;
    std::shared_ptr<const AuthenticatedRuntimePeer> peer_;
    QElapsedTimer partial_;
};
class WindowsDaemonTransport final:public DaemonTransport {
public:
    explicit WindowsDaemonTransport(WindowsRuntimePeerConfiguration configuration)
        :configuration_(std::move(configuration)),verifier_(configuration_),
          listener_(WindowsRuntimePipe::createServer(configuration_.endpoint)) {}
    bool ready() const noexcept { return listener_ && listener_->nativeHandle(); }
    std::unique_ptr<DaemonChannel> accept() override
    {
        if(!listener_ || !listener_->nativeHandle())listener_=WindowsRuntimePipe::createServer(configuration_.endpoint);
        if(!listener_ || !listener_->accept(0ms))return {};
        auto pipe=std::move(listener_);
        auto identity=verifier_.verify(pipe->nativeHandle(),RuntimePeerRole::Frontend);
        if(!identity || identity->contractOnly()) { pipe->close();return {}; }
        return std::make_unique<WindowsDaemonChannel>(std::move(pipe),std::move(identity));
    }
private:
    WindowsRuntimePeerConfiguration configuration_;
    WindowsRuntimePeerVerifier verifier_;
    std::unique_ptr<WindowsRuntimePipe> listener_;
};
int refusal(const char* code) { std::fputs(code,stderr);std::fputc('\n',stderr);return 1; }
}
#endif

int main(int argc,char** argv)
{
    QCoreApplication application(argc,argv);
    QCoreApplication::setOrganizationName(QString::fromLatin1(profile::storage::ClientOrganization.data()));
    QCoreApplication::setApplicationName(QString::fromLatin1(profile::storage::ClientApplication.data()));
    if(argc>2 || (argc==2 && std::string(argv[1])!="--supervised" && std::string(argv[1])!="--daemon")) {
        std::fputs("invalid_daemon_argument\n",stderr);return 1;
    }
#ifdef _WIN32
    // --supervised names the trigger only. It does not prove task registration,
    // logon/crash acceptance or persistence through logout/boot (A12/A14).
    const auto user=captureCurrentRuntimeInteractiveUser();
    if(!user || !user->primaryToken || !user->interactive || user->elevated || user->systemAccount ||
        !user->principal.sessionId)return refusal("interactive_user_required");
    WindowsRuntimeLaunchConfiguration configuration;
    configuration.peers.endpoint.principal=user->principal;
    configuration.peers.endpoint.pipeName=runtimePipeName(user->principal);
    const auto root=QDir::toNativeSeparators(QCoreApplication::applicationDirPath()).toUtf8().toStdString();
    configuration.runtimeImagePath=QDir::toNativeSeparators(QCoreApplication::applicationFilePath()).toUtf8().toStdString();
    configuration.peers.installedRoot=root;
    configuration.peers.runtimeReceiptPath=root+"\\devour-clientd.receipt";
    configuration.peers.frontendReceiptPath=root+"\\devour-frontend.receipt";
    // Fixed protected files only; no principal, installed root, receipt, secret,
    // command or trust override is accepted from argv or the environment.
    const auto image=WindowsRuntimeLauncher::pinInstalledRuntimeImage(configuration);
    if(!image || image->contractOnly() || !image->current())return refusal("provisioning_required");
    client_runtime::WindowsRuntimeOwnerLeaseProvider ownerProvider;
    DaemonHostResult created;
    client_runtime::RuntimeStorageError factoryRefusal{client_runtime::RuntimeStorageError::None};
    try {
    created=ClientDaemonHost::create(ownerProvider,user->principal,
        QUuid::createUuid().toString(QUuid::WithoutBraces),[&factoryRefusal](const client_runtime::RuntimeMutationTicket& ticket) {
            if(!ticket.run([]{}))throw std::runtime_error("owner_admission_required");
            DaemonRuntimeServices services;
            const auto rootStatus=app::windowsClientStorageRootStatus();
            if(rootStatus.rootDirectory.empty() || !rootStatus.held) {
                factoryRefusal=client_runtime::RuntimeStorageError::ProfileUnavailable;
                throw std::runtime_error("runtime_storage_refused");
            }
            auto admittedStorage=client_runtime::RuntimeStorageOwnership::createForCurrentWindowsUser(ticket,rootStatus.rootDirectory);
            if(!admittedStorage.ownership) {
                factoryRefusal=admittedStorage.error;
                throw std::runtime_error("runtime_storage_refused");
            }
            const auto storageOwner=admittedStorage.ownership;
            const auto accounts=app::makeClientAccounts(storageOwner);
            if(!accounts || !accounts->indexReadable()) {
                factoryRefusal=client_runtime::RuntimeStorageError::AccountUnavailable;
                throw std::runtime_error("runtime_storage_refused");
            }
            struct OwnerStoreLifetime {
                std::shared_ptr<client_runtime::RuntimeStorageOwnership> owner;
                std::shared_ptr<app::ClientAccounts> accounts;
                std::shared_ptr<client_runtime::RuntimeKeyPool> keyPool;
                std::shared_ptr<app::SplitTunnelSettings> splitSettings;
                std::shared_ptr<app::SplitTunnelController> split;
                bool logging{};
                ~OwnerStoreLifetime() { if(logging)diagnostics::stop(); }
            };
            auto lifetime=std::make_shared<OwnerStoreLifetime>();
            lifetime->owner=storageOwner;lifetime->accounts=accounts;
            lifetime->keyPool=std::make_shared<client_runtime::RuntimeKeyPool>(app::makeKeyPoolControllerOptions(storageOwner));
            lifetime->splitSettings=std::make_shared<app::SplitTunnelSettings>();
            lifetime->split=std::make_shared<app::SplitTunnelController>(lifetime->splitSettings);
            if(QSettings().value(QString::fromLatin1(app::DiagnosticsEnabledKey),true).toBool()) {
                lifetime->logging=diagnostics::start({
                    .directory=rootStatus.rootDirectory/"diagnostics-runtime",
                    .role=diagnostics::Role::Client,
                    .maximumFileBytes=diagnostics::WindowsClientDiagnosticFileBytes,
                    .decisionFileBytes=diagnostics::WindowsDecisionFileBytes,
                });
                if(lifetime->logging)diagnostics::record(diagnostics::Event::ProcessStarted);
            }
            services.platformLifetime=lifetime;services.commands.split=lifetime->split.get();
            services.storage=client_runtime::runtimeOwnedStateStore(storageOwner,
                std::make_shared<client_runtime::WindowsDpapiRuntimeStateStore>(rootStatus.rootDirectory));
            services.orchestrator=std::make_unique<app::ClientOrchestrator>(app::makeClientLifecycleRuntimeFactory(accounts,storageOwner),
                app::makeLocalAgentVpnAgentFactory(lifetime->splitSettings),app::makeFailoverPersistenceRuntimeFactory(storageOwner));
            services.orchestrator->setClientAccounts(accounts);
            services.orchestrator->setRuntimeStorageMutationAdmission(storageOwner->admission(client_runtime::RuntimeStorageFamily::Account));
            services.orchestrator->setSessionControlClientFactory(app::makeSessionControlClientFactory());
            services.orchestrator->setOpenVpnLanClientFactory(app::makeOpenVpnLanClientFactory());
            services.orchestrator->setKeyPool(lifetime->keyPool.get());
            auto* runtime=services.orchestrator.get();
            auto* split=lifetime->split.get();
            split->setRuntimePolicyAdmission([runtime,settings=lifetime->splitSettings,ticket,admit=app::makeSplitTunnelPolicyAdmission()](const agent::SplitTunnelPolicy& policy) mutable {
                QString refusal=QStringLiteral("admission");
                if(!runtime->runtimeWorkflowEffectCurrent(ticket))return refusal;
                if(!ticket.run([&] {
                    const auto current=settings->policy();
                    if((policy.mode!=current.mode || policy.applicationsMode!=current.applicationsMode || policy.executables!=current.executables) && runtime->canDisconnect()) {
                        refusal=QStringLiteral("disconnect");return;
                    }
                    const auto result=app::runAgentCall([&] {return admit(policy);});
                    refusal=result.succeeded()?QString{}:
                        (result.error==agent::LocalAgentError::CapabilityUnavailable || result.error==agent::LocalAgentError::ProtocolVersionMismatch)?QStringLiteral("capability"):QStringLiteral("admission");
                }))return QStringLiteral("admission");
                return refusal;
            });
            runtime->setSplitTunnelRefreshCallback([split] {split->refresh();});
            QObject::connect(split,&app::SplitTunnelController::policyUpdated,runtime,&app::ClientOrchestrator::splitTunnelPolicyUpdated);
            const auto refreshProtocol=[runtime,split] {
                split->setApplicationProtocol(runtime->applicationRoutingProtocol());
            };
            QObject::connect(runtime,&app::ClientOrchestrator::connectionChanged,split,refreshProtocol);
            QObject::connect(runtime,&app::ClientOrchestrator::keyPoolChanged,split,refreshProtocol);
            QObject::connect(runtime,&app::ClientOrchestrator::routeDataChanged,split,refreshProtocol);
            QTimer::singleShot(0, split, [controller = std::weak_ptr(lifetime->split)] {
                auto capabilities = app::runAgentCall(app::readApplicationRoutingCapabilities);
                if (const auto live = controller.lock()) live->setApplicationRoutingCapabilities(std::move(capabilities));
            });
            refreshProtocol();runtime->refreshSplitTunnelPolicy();
            services.quiesce=[runtime,storageOwner] {
                storageOwner->freezeForMaintenance();
                runtime->suspendBackgroundWorkForMemoryLimit();
            };
            // A8 owns authenticated receipt preparation and native exact-own
            // proof integration. Missing preparation grants no fresh Start.
            services.prepareStartReceipt=[](const std::string&,const QJsonObject&)
                ->std::optional<client_runtime::RuntimeConnectionReceipt> { return {}; };
            services.observeReceipt=[]()->std::optional<client_runtime::RuntimeConnectionReceipt> { return {}; };
            return services;
        });
    } catch(...) {return refusal("runtime_storage_unavailable");}
    if(!created.host)return refusal(factoryRefusal!=client_runtime::RuntimeStorageError::None?
        client_runtime::runtimeStorageErrorCode(factoryRefusal):client_runtime::runtimeOwnerError(created.status));
    auto transport=std::make_unique<WindowsDaemonTransport>(configuration.peers);
    if(!transport->ready() || !created.host->setTransport(std::move(transport)))return refusal("control_endpoint_unavailable");
    QElapsedTimer monotonic;monotonic.start();
    QTimer pump;pump.setInterval(10);
    QObject::connect(&pump,&QTimer::timeout,&application,[&] {
        if(!image->current() || !created.host->pump(QDateTime::currentMSecsSinceEpoch(),monotonic.elapsed()).admitted)
            application.exit(1);
    });
    pump.start();return application.exec();
#else
    std::fputs("platform_unavailable\n",stderr);return 1;
#endif
}
