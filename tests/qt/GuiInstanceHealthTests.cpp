#include "app/GuiInstanceHealth.h"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEvent>
#include <QFile>
#include <QLocalServer>
#include <QLocalSocket>
#include <QTimer>
#include <QTemporaryDir>
#include <QUuid>
#include <iostream>
#include <stdexcept>
#ifdef _WIN32
#include "app/ResponsiveTunnelAgent.h"
#include "app/WindowsDesktopQuit.h"
#include <QProcess>
#include <QSettings>
#include <atomic>
#include <chrono>
#include <thread>
#include <utility>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstring>
#endif

using namespace devour::app;
void expect(bool value,const char* reason){if(!value)throw std::runtime_error(reason);}
QString name(){return QStringLiteral("Devour.Test.GuiHealth.")+QUuid::createUuid().toString(QUuid::Id128);}

#ifdef _WIN32
namespace {
int installerExitChild(bool disconnect)
{
    class TrayQuitVeto final : public QObject {
        bool eventFilter(QObject*, QEvent* event) override { return event->type() == QEvent::Quit; }
    } veto;
    QCoreApplication::instance()->installEventFilter(&veto);
    bool stopping = disconnect;
    bool awaitingOwnerStop = disconnect;
    bool dispatchedStop = false;
    WindowsDesktopQuit quit([&] { dispatchedStop = true; }, [&] { return stopping; },
        [&] { return awaitingOwnerStop; });
    QTimer::singleShot(0, &quit, [&] {
        std::cout << "elevation-completed" << std::endl;
        quit.requestInstallerExit();
    });
    if (disconnect) {
        QTimer::singleShot(100, &quit, [&] {
            stopping = false;
            quit.finishIfStopped();
        });
        QTimer::singleShot(200, &quit, [&] {
            std::cout << "owner-stop-accepted" << std::endl;
            awaitingOwnerStop = false;
            quit.finishIfStopped();
        });
    }
    const auto result = QCoreApplication::exec();
    return dispatchedStop ? 4 : result;
}

void installerExitWaitsForDisconnectDuringElevation()
{
    for (const bool disconnect : {false, true}) {
        QProcess child;
        child.start(QCoreApplication::applicationFilePath(),
            {QStringLiteral("--installer-exit-child"), disconnect ? QStringLiteral("disconnect") : QStringLiteral("passive")});
        expect(child.waitForStarted(3000) && child.waitForFinished(3000) &&
            child.exitStatus() == QProcess::NormalExit && child.exitCode() == 0,
            "installer exit must complete without dispatching a fresh Stop");
        const auto output = child.readAllStandardOutput();
        expect(output.contains("elevation-completed"), "installer fixture must complete elevation");
        expect(output.contains("owner-stop-accepted") == disconnect,
            "installer exit overtook the outstanding owner Stop");
    }
}

void expiredInstallerExitKeepsTheWindow()
{
    using namespace std::chrono_literals;
    bool awaitingOwnerStop = true;
    unsigned acknowledged = 0, expired = 0;
    WindowsDesktopQuit quit([] {}, [] { return false; }, [&] { return awaitingOwnerStop; },
        [&] { ++acknowledged; return true; }, [&] { ++expired; });
    quit.requestInstallerExitWithin(50ms);
    expect(quit.pending(), "a held installer exit must be pending");
    QTimer::singleShot(400, &quit, [] { QCoreApplication::exit(6); });
    expect(QCoreApplication::exec() == 6, "a held installer exit closed the window");
    expect(expired == 1 && !quit.pending(), "a held installer exit must expire once");
    awaitingOwnerStop = false;
    QTimer::singleShot(0, &quit, [&] { quit.finishIfStopped(); });
    QTimer::singleShot(200, &quit, [] { QCoreApplication::exit(7); });
    expect(QCoreApplication::exec() == 7 && acknowledged == 0,
        "a late Stop confirmation closed the window after the installer had refused");
}

int quitChild(const QString& endpoint, const QString& settingsFile, const QString& scenario)
{
    using namespace std::chrono_literals;
    const bool idle = scenario == QStringLiteral("idle");
    const bool confirmedStop = scenario == QStringLiteral("confirmed");
    const bool serviceUnavailable = scenario == QStringLiteral("service-unavailable");
    bool dropFirstReply = scenario == QStringLiteral("pending");
    bool confirmationScheduled = false;
    QLocalServer server;
    server.setSocketOptions(QLocalServer::UserAccessOption);
    if (!server.listen(endpoint)) return 3;
    bool stopping = false;
    WindowsDesktopQuit quit([&] {
        // Model the durable local Stop intent followed by a separate
        // protection exchange while the ordinary Connect RPC is still held.
        QSettings settings(settingsFile, QSettings::IniFormat);
        settings.setValue(QStringLiteral("ownerStop"), true);
        settings.sync();
        stopping = !idle;
    }, [&] { return stopping; }, [=] { return serviceUnavailable; });
    QObject::connect(&server, &QLocalServer::newConnection, &server, [&] {
        while (auto* peer = server.nextPendingConnection()) {
            if (std::exchange(dropFirstReply, false)) {
                // The old pipe can disappear before a relaunch reads the ACK.
                peer->abort();
                peer->deleteLater();
                continue;
            }
            serveGuiInstanceHealth(peer, [&](GuiInstanceRequest) {
                if (quit.pending() && confirmedStop && !std::exchange(confirmationScheduled, true)) {
                    QTimer::singleShot(50, &quit, [&] {
                        stopping = false;
                        quit.finishIfStopped();
                    });
                }
                return quit.pending() ? GuiInstanceHealth::Closing : GuiInstanceHealth::Starting;
            });
        }
    });
    QObject::connect(QCoreApplication::instance(), &QCoreApplication::aboutToQuit, [] {
        std::cout << "graceful-quit" << std::endl;
    });
    std::atomic<bool> rpcEntered{idle};
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, &quit, [&] {
        if (!rpcEntered.load()) return;
        poll.stop();
        quit.request();
        std::cout << "quit-requested" << std::endl;
        if (scenario == QStringLiteral("repeat")) {
            QTimer::singleShot(200, &quit, [&] { quit.request(); });
        }
    });
    poll.start(1);
    if (!idle) QTimer::singleShot(0, &quit, [&] {
        runAgentCall([&] {
            rpcEntered.store(true);
            std::this_thread::sleep_for(150s);
        });
    });
    return QCoreApplication::exec();
}

void quitDuringHeldRpcAndRelaunch()
{
    QTemporaryDir temporary;
    expect(temporary.isValid(), "Quit fixture directory creates");
    const auto settingsFile = temporary.filePath(QStringLiteral("intent.ini"));
    const auto executable = QCoreApplication::applicationFilePath();
    for (const auto& scenario : {QStringLiteral("idle"), QStringLiteral("confirmed"),
                                QStringLiteral("pending"), QStringLiteral("repeat"),
                                QStringLiteral("service-unavailable")}) {
        const bool repeatQuit = scenario == QStringLiteral("repeat");
        const bool idle = scenario == QStringLiteral("idle");
        QFile::remove(settingsFile);
        const auto endpoint = name();
        QProcess child;
        child.start(executable, {QStringLiteral("--quit-child"), endpoint, settingsFile, scenario});
        expect(child.waitForStarted(3000), "Quit fixture process starts");
        QElapsedTimer startup;
        startup.start();
        QByteArray output;
        while (!output.contains("quit-requested") && startup.elapsed() < 3000) {
            if (!child.bytesAvailable()) child.waitForReadyRead(100);
            output += child.readAllStandardOutput();
            if (child.state() == QProcess::NotRunning && !child.bytesAvailable()) break;
        }
        expect(output.contains("quit-requested"), "Quit fixture completed owner Stop dispatch");
        QElapsedTimer elapsed;
        elapsed.start();
        auto handoff = GuiInstanceHandoff::Missing;
        if (!idle) {
            handoff = requestGuiInstanceHealth(endpoint, GuiInstanceRequest::Show, 150);
            expect(handoff == (scenario == QStringLiteral("pending")
                ? GuiInstanceHandoff::Unresponsive : GuiInstanceHandoff::Closing),
                "relaunch observes Closing or an early disconnect on the real pipe");
            handoff = awaitGuiInstanceHandoff(endpoint, handoff);
        }
        const bool finished = child.state() == QProcess::NotRunning || child.waitForFinished(250);
        if (!finished) {
            child.kill();
            child.waitForFinished();
        }
        expect(finished, repeatQuit ? "a second Quit did not expedite abandonment" :
            "Quit was pinned by the held RPC beyond the GUI exit budget");
        expect(child.exitStatus() == QProcess::NormalExit && child.exitCode() == 0,
            "bounded Quit exits successfully");
        expect(elapsed.elapsed() < (repeatQuit ? 1500 : 2150),
            "the full Quit elapsed time stayed within its budget");
        output += child.readAllStandardOutput();
        expect(output.contains("graceful-quit") == idle,
            "idle Quit takes normal Qt teardown and held RPCs do not unwind Qt");
        expect(QSettings(settingsFile, QSettings::IniFormat).value(QStringLiteral("ownerStop")).toBool(),
            "Quit exits only after the negative intent has been synced");
        expect(handoff == GuiInstanceHandoff::Missing &&
            requestGuiInstanceHealth(endpoint, GuiInstanceRequest::Show, 100) == GuiInstanceHandoff::Missing,
            "the dying instance releases its endpoint within the same bounded handoff");
        const auto exitElapsed = elapsed.elapsed();
        QProcess replacement;
        replacement.start(executable, {QStringLiteral("--quit-relaunch"), endpoint});
        expect(replacement.waitForStarted(3000) && replacement.waitForFinished(3000) &&
            replacement.exitStatus() == QProcess::NormalExit && replacement.exitCode() == 0,
            "an immediate relaunch can bind the same GUI instance endpoint");
        std::cout << "PASS Quit " << scenario.toStdString() << " and relaunch in "
            << exitElapsed << " ms (prior instance exit)" << std::endl;
    }
}
} // namespace
#endif

int main(int argc,char** argv){
    QCoreApplication application(argc,argv);
#ifdef _WIN32
    const auto arguments = application.arguments();
    if (arguments.size() == 3 && arguments[1] == QStringLiteral("--installer-exit-child"))
        return installerExitChild(arguments[2] == QStringLiteral("disconnect"));
    if (arguments.size() == 5 && arguments[1] == QStringLiteral("--quit-child"))
        return quitChild(arguments[2], arguments[3], arguments[4]);
    if (arguments.size() == 3 && arguments[1] == QStringLiteral("--quit-relaunch")) {
        QLocalServer replacement;
        replacement.setSocketOptions(QLocalServer::UserAccessOption);
        return replacement.listen(arguments[2]) ? 0 : 3;
    }
#endif
    try{
        expect(requestGuiInstanceHealth(name(),GuiInstanceRequest::Show,100)==GuiInstanceHandoff::Missing,"missing endpoint is typed separately");
#ifdef _WIN32
        {
            const auto endpoint=name();const auto path=(QStringLiteral("\\\\.\\pipe\\")+endpoint).toStdWString();
            struct PipeHandle{HANDLE value{INVALID_HANDLE_VALUE};~PipeHandle(){if(value!=INVALID_HANDLE_VALUE)CloseHandle(value);}};
            PipeHandle server{CreateNamedPipeW(path.c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,1U,4096U,4096U,0U,nullptr)};
            expect(server.value!=INVALID_HANDLE_VALUE,"owned busy pipe fixture creates");
            PipeHandle occupied{CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE,0U,nullptr,OPEN_EXISTING,FILE_FLAG_OVERLAPPED,nullptr)};
            expect(occupied.value!=INVALID_HANDLE_VALUE,"owned busy pipe fixture occupies its only instance");
            QElapsedTimer elapsed;elapsed.start();
            expect(requestGuiInstanceHealth(endpoint,GuiInstanceRequest::Show,100)==GuiInstanceHandoff::Unresponsive,
                "busy pipe was mistaken for a missing primary instance");
            expect(elapsed.elapsed()<1000,"Qt's five-second busy-pipe connect escaped the whole health budget");
        }
#else
        {
            QTemporaryDir temporary;
            expect(temporary.isValid(),"stale Unix socket fixture directory creates");
            const auto endpoint=temporary.path()+QStringLiteral("/stale.sock");
            const auto encoded=endpoint.toUtf8();sockaddr_un address{};address.sun_family=AF_UNIX;
            expect(encoded.size()<static_cast<qsizetype>(sizeof(address.sun_path)),"scratch Unix endpoint fits sockaddr_un");
            std::memcpy(address.sun_path,encoded.constData(),static_cast<std::size_t>(encoded.size()));
            const int socket=::socket(AF_UNIX,SOCK_STREAM,0);
            expect(socket>=0,"stale Unix socket creates");
            const bool bound=::bind(socket,reinterpret_cast<const sockaddr*>(&address),sizeof(address))==0;
            ::close(socket);
            expect(bound,"stale Unix socket binds without any listener");
            expect(requestGuiInstanceHealth(endpoint,GuiInstanceRequest::Show,100)==GuiInstanceHandoff::Missing,
                "proven refused stale endpoint blocked recovery as if it were a live instance");
            expect(QFile::exists(endpoint)&&QFile::remove(endpoint),"probe modified a stale socket before its owner chose recovery");
        }
#endif
        for(const auto health:{GuiInstanceHealth::Ready,GuiInstanceHealth::Starting,GuiInstanceHealth::Recovery,GuiInstanceHealth::Closing}){
            QLocalServer server;server.setSocketOptions(QLocalServer::UserAccessOption);const auto endpoint=name();
            expect(server.listen(endpoint),"private fixture listener creates");
            unsigned calls=0;GuiInstanceRequest seen=GuiInstanceRequest::Show;
            QObject::connect(&server,&QLocalServer::newConnection,&server,[&]{while(auto* peer=server.nextPendingConnection())
                serveGuiInstanceHealth(peer,[&](GuiInstanceRequest request){++calls;seen=request;return health;});});
            const auto expected=health==GuiInstanceHealth::Ready?GuiInstanceHandoff::Ready:health==GuiInstanceHealth::Starting?GuiInstanceHandoff::Starting:
                health==GuiInstanceHealth::Recovery?GuiInstanceHandoff::Recovery:GuiInstanceHandoff::Closing;
            const auto request=health==GuiInstanceHealth::Closing?GuiInstanceRequest::Restart:
                health==GuiInstanceHealth::Starting?GuiInstanceRequest::Presence:GuiInstanceRequest::Show;
            expect(requestGuiInstanceHealth(endpoint,request,500)==expected&&calls==1U&&seen==request,"real socket carries bounded request and precise versioned health ACK");
        }
        {
            // A sign-in start that meets a closing instance keeps asking for
            // presence only; a retry must not turn into a request for a window.
            QLocalServer server;server.setSocketOptions(QLocalServer::UserAccessOption);const auto endpoint=name();
            expect(server.listen(endpoint),"closing fixture listener creates");
            unsigned calls=0;bool onlyPresence=true;
            QObject::connect(&server,&QLocalServer::newConnection,&server,[&]{while(auto* peer=server.nextPendingConnection())
                serveGuiInstanceHealth(peer,[&](GuiInstanceRequest request){
                    onlyPresence=onlyPresence&&request==GuiInstanceRequest::Presence;
                    return ++calls<3U?GuiInstanceHealth::Closing:GuiInstanceHealth::Ready;});});
            const auto first=requestGuiInstanceHealth(endpoint,GuiInstanceRequest::Presence,500);
            expect(first==GuiInstanceHandoff::Closing&&
                awaitGuiInstanceHandoff(endpoint,first,GuiInstanceRequest::Presence)==GuiInstanceHandoff::Ready&&
                calls>=3U&&onlyPresence,"a repeated sign-in start asked the running instance for its window");
        }
        for(const auto malformed:{false,true}){
            QLocalServer server;server.setSocketOptions(QLocalServer::UserAccessOption);const auto endpoint=name();expect(server.listen(endpoint),"bad-ACK fixture creates");
            QObject::connect(&server,&QLocalServer::newConnection,&server,[&]{while(auto* peer=server.nextPendingConnection()){
                QObject::connect(peer,&QLocalSocket::disconnected,peer,&QObject::deleteLater);
                if(malformed){peer->write("RB_GUI_INSTANCE9 ready\n");peer->flush();peer->disconnectFromServer();}
            }});
            QElapsedTimer elapsed;elapsed.start();
            expect(requestGuiInstanceHealth(endpoint,GuiInstanceRequest::Show,100)==GuiInstanceHandoff::Unresponsive,"connect without valid ACK never reports healthy handoff");
            expect(elapsed.elapsed()<1500,"whole handoff deadline stays bounded");
            expect(server.isListening(),"health failure never unlinks or replaces a live endpoint");
        }
#ifdef _WIN32
        installerExitWaitsForDisconnectDuringElevation();
        expiredInstallerExitKeepsTheWindow();
        quitDuringHeldRpcAndRelaunch();
#endif
        std::cout<<"PASS local sockets: instance health, bounded handoff and Quit during a held RPC; no installed process\n";
        return 0;
    }catch(const std::exception& error){std::cerr<<"FAIL "<<error.what()<<'\n';return 1;}
}
