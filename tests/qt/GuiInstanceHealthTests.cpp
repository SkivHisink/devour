#include "app/GuiInstanceHealth.h"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QFile>
#include <QLocalServer>
#include <QLocalSocket>
#include <QTimer>
#include <QTemporaryDir>
#include <QUuid>
#include <iostream>
#include <stdexcept>
#ifdef _WIN32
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
int main(int argc,char** argv){
    QCoreApplication application(argc,argv);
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
            const auto request=health==GuiInstanceHealth::Closing?GuiInstanceRequest::Restart:GuiInstanceRequest::Show;
            expect(requestGuiInstanceHealth(endpoint,request,500)==expected&&calls==1U&&seen==request,"real socket carries bounded request and precise versioned health ACK");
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
        std::cout<<"PASS real local sockets: missing/ready/starting/recovery/closing, explicit restart, bad/no ACK, bounded deadline; no GUI or installed process\n";
        return 0;
    }catch(const std::exception& error){std::cerr<<"FAIL "<<error.what()<<'\n';return 1;}
}
