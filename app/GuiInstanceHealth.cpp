#include "app/GuiInstanceHealth.h"
#include <QElapsedTimer>
#include <QEventLoop>
#include <QLocalSocket>
#include <QThread>
#include <QTimer>
#include <algorithm>
#include <memory>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace devour::app {
namespace {
constexpr qsizetype MaximumFrame=32;
QByteArray requestFrame(GuiInstanceRequest request){
    switch(request){
    case GuiInstanceRequest::Show:return QByteArrayLiteral("RB_GUI_REQUEST1 show\n");
    case GuiInstanceRequest::Restart:return QByteArrayLiteral("RB_GUI_REQUEST1 restart\n");
    case GuiInstanceRequest::Presence:return QByteArrayLiteral("RB_GUI_REQUEST1 presence\n");
    }return {};
}
QByteArray acknowledgement(GuiInstanceHealth health){
    switch(health){
    case GuiInstanceHealth::Ready:return QByteArrayLiteral("RB_GUI_INSTANCE1 ready\n");
    case GuiInstanceHealth::Starting:return QByteArrayLiteral("RB_GUI_INSTANCE1 starting\n");
    case GuiInstanceHealth::Recovery:return QByteArrayLiteral("RB_GUI_INSTANCE1 recovery\n");
    case GuiInstanceHealth::Closing:return QByteArrayLiteral("RB_GUI_INSTANCE1 closing\n");
    }return {};
}
GuiInstanceHandoff parseAcknowledgement(const QByteArray& value){
    if(value==acknowledgement(GuiInstanceHealth::Ready))return GuiInstanceHandoff::Ready;
    if(value==acknowledgement(GuiInstanceHealth::Starting))return GuiInstanceHandoff::Starting;
    if(value==acknowledgement(GuiInstanceHealth::Recovery))return GuiInstanceHandoff::Recovery;
    if(value==acknowledgement(GuiInstanceHealth::Closing))return GuiInstanceHandoff::Closing;
    return GuiInstanceHandoff::Unresponsive;
}
}
GuiInstanceHandoff requestGuiInstanceHealth(const QString& serverName,GuiInstanceRequest request,int budgetMilliseconds)
{
    if(serverName.isEmpty())return GuiInstanceHandoff::Missing;
    if(budgetMilliseconds<=0)return GuiInstanceHandoff::Unresponsive;
    QLocalSocket peer;peer.setReadBufferSize(MaximumFrame+1);
    QEventLoop loop;QTimer timer;timer.setSingleShot(true);
    GuiInstanceHandoff result=GuiInstanceHandoff::Unresponsive;
    QByteArray received;bool complete=false;
    const auto finish=[&](GuiInstanceHandoff value){if(!complete){complete=true;result=value;loop.quit();}};
    QObject::connect(&timer,&QTimer::timeout,&loop,[&]{finish(GuiInstanceHandoff::Unresponsive);});
    const auto sendRequest=[&]{
        const auto frame=requestFrame(request);
        if(peer.write(frame)!=frame.size())finish(GuiInstanceHandoff::Unresponsive);
    };
    QObject::connect(&peer,&QLocalSocket::connected,&loop,sendRequest);
    QObject::connect(&peer,&QLocalSocket::readyRead,&loop,[&]{
        received+=peer.readAll();
        if(received.size()>MaximumFrame)finish(GuiInstanceHandoff::Unresponsive);
        else if(received.contains('\n'))finish(parseAcknowledgement(received));
    });
    QObject::connect(&peer,&QLocalSocket::errorOccurred,&loop,[&](QLocalSocket::LocalSocketError error){
        bool missing=error==QLocalSocket::ServerNotFoundError;
#ifndef _WIN32
        missing=missing||error==QLocalSocket::ConnectionRefusedError;
#endif
        finish(missing?GuiInstanceHandoff::Missing:GuiInstanceHandoff::Unresponsive);
    });
    QObject::connect(&peer,&QLocalSocket::disconnected,&loop,[&]{
        if(!complete)finish(parseAcknowledgement(received));
    });
    timer.start((std::min)(budgetMilliseconds,3000));
#ifdef _WIN32
    // Qt's Windows connectToServer waits five seconds on a busy pipe before
    // returning. An immediate overlapped open preserves our whole-call budget;
    // busy/access/refused peers never become proof that the endpoint is absent.
    const auto prefix=QStringLiteral("\\\\.\\pipe\\");
    const auto path=(serverName.startsWith(prefix)?serverName:prefix+serverName).toStdWString();
    const auto pipe=CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE,0U,nullptr,OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr);
    if(pipe==INVALID_HANDLE_VALUE){
        finish(GetLastError()==ERROR_FILE_NOT_FOUND?GuiInstanceHandoff::Missing:GuiInstanceHandoff::Unresponsive);
    }else if(!peer.setSocketDescriptor(reinterpret_cast<qintptr>(pipe),QLocalSocket::ConnectedState,QIODevice::ReadWrite)){
        if(peer.socketDescriptor()!=reinterpret_cast<qintptr>(pipe))CloseHandle(pipe);
        finish(GuiInstanceHandoff::Unresponsive);
    }else sendRequest();
#else
    peer.connectToServer(serverName);
#endif
    if(!complete)loop.exec();
    peer.abort();return result;
}

GuiInstanceHandoff awaitGuiInstanceHandoff(const QString& serverName, GuiInstanceHandoff handoff,
    const GuiInstanceRequest request)
{
    const auto exiting = [](GuiInstanceHandoff value) {
#ifdef _WIN32
        if (value == GuiInstanceHandoff::Unresponsive) return true;
#endif
        return value == GuiInstanceHandoff::Closing;
    };
    if (!exiting(handoff)) return handoff;
    QElapsedTimer deadline;
    deadline.start();
    while (exiting(handoff)) {
        constexpr qint64 RetryBudgetMilliseconds = 3000;
        const auto remaining = RetryBudgetMilliseconds - deadline.elapsed();
        if (remaining <= 50) break;
        QThread::msleep(50);
        handoff = requestGuiInstanceHealth(serverName, request,
            static_cast<int>((std::min)(remaining - 50, qint64{100})));
    }
    return handoff;
}

void serveGuiInstanceHealth(QLocalSocket* peer,std::function<GuiInstanceHealth(GuiInstanceRequest)> handler,int budgetMilliseconds)
{
    if(!peer)return;
    peer->setReadBufferSize(MaximumFrame+1);
    auto* timer=new QTimer(peer);timer->setSingleShot(true);
    QObject::connect(peer,&QLocalSocket::disconnected,peer,&QObject::deleteLater);
    QObject::connect(timer,&QTimer::timeout,peer,[peer]{peer->abort();peer->deleteLater();});
    struct RequestState{QByteArray bytes;bool handled=false;};
    const auto state=std::make_shared<RequestState>();
    const auto consume=[peer,timer,state,handler=std::move(handler)]{
        if(state->handled)return;
        state->bytes+=peer->readAll();
        if(state->bytes.size()>MaximumFrame){state->handled=true;peer->abort();peer->deleteLater();return;}
        if(!state->bytes.contains('\n'))return;
        state->handled=true;timer->stop();
        GuiInstanceRequest request;
        if(state->bytes==requestFrame(GuiInstanceRequest::Show))request=GuiInstanceRequest::Show;
        else if(state->bytes==requestFrame(GuiInstanceRequest::Restart))request=GuiInstanceRequest::Restart;
        else if(state->bytes==requestFrame(GuiInstanceRequest::Presence))request=GuiInstanceRequest::Presence;
        else{peer->abort();peer->deleteLater();return;}
        if(!handler){peer->abort();peer->deleteLater();return;}
        GuiInstanceHealth health=GuiInstanceHealth::Recovery;
        try{health=handler(request);}catch(...){peer->abort();peer->deleteLater();return;}
        peer->write(acknowledgement(health));peer->flush();peer->disconnectFromServer();
    };
    QObject::connect(peer,&QLocalSocket::readyRead,peer,consume);
    timer->start((std::clamp)(budgetMilliseconds,1,3000));
    if(peer->bytesAvailable())QTimer::singleShot(0,peer,consume);
}
} // namespace devour::app
