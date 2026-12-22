#include "app/AgentMcp.h"
#include "app/ApplicationController.h"
#include "app/ModManager.h"

#include <QCryptographicHash>
#include <QDeadlineTimer>
#include <QElapsedTimer>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QStandardPaths>
#include <QTimer>

#include <array>
#include <algorithm>
#include <cstdio>
#include <memory>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace devour::app {
namespace {

constexpr int RequestLimit = 8192;
constexpr int ResponseLimit = 512 * 1024;
constexpr int TimeoutMs = 3000;
const QString Protocol = QStringLiteral("2025-11-25");

QString endpoint(const QString& guiScope)
{
    if (guiScope.isEmpty()) return {};
#ifdef _WIN32
    return guiScope + QStringLiteral(".agent.v1");
#else
    const auto dir = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation);
    const auto digest = QCryptographicHash::hash(guiScope.toUtf8(), QCryptographicHash::Sha256).toHex().left(16);
    const auto name = QStringLiteral("devour-agent-v1-") + QString::fromLatin1(digest);
    return dir.isEmpty() ? QString{} : QDir(dir).filePath(name);
#endif
}

#ifdef _WIN32
bool sameUserAndSession(const ULONG peerId, const ULONG peerSession)
{
    DWORD session = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session) || peerSession != session)
        return false;
    const auto closer = [](const HANDLE handle) { CloseHandle(handle); };
    using Handle = std::unique_ptr<void, decltype(closer)>;
    const Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, peerId), closer);
    if (!process) return false;
    HANDLE peerToken = nullptr, selfToken = nullptr;
    if (!OpenProcessToken(process.get(), TOKEN_QUERY, &peerToken)) return false;
    const Handle peerOwner(peerToken, closer);
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &selfToken)) return false;
    const Handle selfOwner(selfToken, closer);
    alignas(TOKEN_USER) std::array<unsigned char, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> peerUser{}, selfUser{};
    DWORD used = 0;
    if (!GetTokenInformation(peerOwner.get(), TokenUser, peerUser.data(),
            static_cast<DWORD>(peerUser.size()), &used) ||
        !GetTokenInformation(selfOwner.get(), TokenUser, selfUser.data(),
            static_cast<DWORD>(selfUser.size()), &used)) return false;
    return EqualSid(reinterpret_cast<const TOKEN_USER*>(peerUser.data())->User.Sid,
        reinterpret_cast<const TOKEN_USER*>(selfUser.data())->User.Sid) != FALSE;
}
#else
bool sameUser(const QLocalSocket& peer)
{
#ifdef Q_OS_LINUX
    ucred credentials{};
    socklen_t bytes = sizeof(credentials);
    return ::getsockopt(static_cast<int>(peer.socketDescriptor()), SOL_SOCKET, SO_PEERCRED,
        &credentials, &bytes) == 0 && bytes == sizeof(credentials) && credentials.uid == ::geteuid();
#else
    uid_t user{};
    gid_t group{};
    return ::getpeereid(static_cast<int>(peer.socketDescriptor()), &user, &group) == 0 && user == ::geteuid();
#endif
}
#endif

bool connectLocal(QLocalSocket& peer, const QString& name, const int budgetMs)
{
    if (name.isEmpty() || budgetMs <= 0) return false;
#ifdef _WIN32
    const auto path = (QStringLiteral("\\\\.\\pipe\\") + name).toStdWString();
    const QDeadlineTimer deadline(budgetMs, Qt::PreciseTimer);
    auto pipe = INVALID_HANDLE_VALUE;
    while (!deadline.hasExpired()) {
        pipe = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_PIPE_BUSY) return false;
        const auto remaining = deadline.remainingTime();
        if (remaining <= 0 || !WaitNamedPipeW(path.c_str(), static_cast<DWORD>(remaining))) return false;
    }
    if (pipe == INVALID_HANDLE_VALUE) return false;
    const auto descriptor = reinterpret_cast<qintptr>(pipe);
    ULONG serverId = 0, serverSession = 0;
    if (GetNamedPipeServerProcessId(pipe, &serverId) && GetNamedPipeServerSessionId(pipe, &serverSession) &&
        sameUserAndSession(serverId, serverSession) && peer.setSocketDescriptor(descriptor)) return true;
    if (peer.socketDescriptor() != descriptor) CloseHandle(pipe);
    return false;
#else
    peer.connectToServer(name);
    return peer.waitForConnected(budgetMs) && sameUser(peer);
#endif
}

QJsonObject result(const QJsonValue& id, const QJsonObject& value)
{
    return {{"jsonrpc", "2.0"}, {"id", id}, {"result", value}};
}

QJsonObject failure(const QJsonValue& id, const int code, const QString& message)
{
    return {{"jsonrpc", "2.0"}, {"id", id},
        {"error", QJsonObject{{"code", code}, {"message", message}}}};
}

QByteArray wire(const QJsonObject& message)
{
    return QJsonDocument(message).toJson(QJsonDocument::Compact) + '\n';
}

QJsonObject selectFields(const QVariantMap& value, std::initializer_list<QString> fields)
{
    QJsonObject result;
    for (const auto& field : fields) {
        if (value.contains(field)) result.insert(field, QJsonValue::fromVariant(value.value(field)));
    }
    return result;
}

QJsonObject exitCheck(const ApplicationController& app)
{
    const auto exits = app.exits();
    const auto options = exits.value("options").toList();
    int selectable = 0;
    for (const auto& value : options) {
        const auto row = value.toMap();
        if (!row.value("locked").toBool() && row.value("entryCount").toInt() > 0) ++selectable;
    }
    return {{"source", exits.value("source").toString()}, {"refreshing", exits.value("refreshing").toBool()},
        {"profile_region", app.exitRegion()}, {"listed", options.size()}, {"reachable", selectable},
        {"can_choose", exits.value("chooseExit").toBool() && selectable > 1},
        {"current", exits.value("current").toString()}, {"mode", exits.value("mode").toString()},
        {"blocked", exits.value("blocked").toString()}};
}

QJsonObject directory(const ApplicationController& app)
{
    QJsonArray entries;
    for (const auto& value : app.entryServers()) {
        entries.append(selectFields(value.toMap(), {"code", "displayName", "city", "protocols"}));
    }
    QJsonArray exits;
    for (const auto& value : app.exits().value("options").toList()) {
        exits.append(selectFields(value.toMap(), {"code", "region", "label", "locked", "entryCount"}));
    }
    if (exits.isEmpty() && !app.exitRegion().isEmpty())
        exits.append(QJsonObject{{"region", app.exitRegion()}, {"source", "profile"}});
    QJsonObject groups;
    if (const auto* pool = app.keyPool()) {
        for (const auto& value : pool->property("keys").toList()) {
            const auto key = value.toMap();
            const auto id = key.value("serverId").toString();
            auto group = groups.value(id).toObject();
            group.insert("name", key.value("serverLabel").toString());
            group.insert("key_count", group.value("key_count").toInt() + 1);
            groups.insert(id, group);
        }
    }
    QJsonArray saved;
    for (auto group = groups.constBegin(); group != groups.constEnd(); ++group) saved.append(group.value());
    return {{"entries", entries}, {"exits", exits}, {"saved_servers", saved}, {"exit_status", exitCheck(app)}};
}

QJsonObject toolResult(const QJsonValue& id, const QJsonObject& data)
{
    const QJsonArray content{QJsonObject{{"type", "text"},
        {"text", QString::fromUtf8(QJsonDocument(data).toJson(QJsonDocument::Compact))}}};
    return result(id, {{"structuredContent", data}, {"content", content}, {"isError", false}});
}

QJsonObject routeSmoke(const ApplicationController& app)
{
    const auto entry = app.activeEntryCode();
    const auto entries = app.entryServers();
    const auto exits = app.exits();
    const auto exit = exits.value("current").toString();
    const auto options = exits.value("options").toList();
    const bool entryListed = std::ranges::any_of(entries, [&](const QVariant& row) {
        return row.toMap().value("code").toString() == entry;
    });
    const bool exitListed = std::ranges::any_of(options, [&](const QVariant& row) {
        return row.toMap().value("code").toString() == exit;
    });
    const auto entryStatus = app.online() && !app.poolSourceActive() ?
        (entryListed ? "pass" : "fail") : "not_applicable";
    const auto exitStatus = exits.value("available").toBool() && !exit.isEmpty() ?
        (exitListed ? "pass" : "fail") : "not_applicable";
    return {{"active_entry_listed", entryStatus}, {"current_exit_listed", exitStatus}};
}

QJsonObject dispatch(const QJsonObject& request, ModManager& mods, const ApplicationController& app)
{
    const auto id = request.value("id");
    if (!mods.agentEnabled())
        return failure(id, -32001, QStringLiteral("Install and enable an MCP mod in Settings > Mods."));
    const auto method = request.value("method").toString();
    if (method == "devour/modReady") return result(id, {});
    auto params = request.value("params").toObject();
    params.remove("_meta");
    if (method == "tools/list") {
        if (!params.isEmpty()) return failure(id, -32602, QStringLiteral("This tool list has no cursor."));
        return result(id, {{"tools", mods.tools()}});
    }
    if (method != "tools/call") return failure(id, -32601, QStringLiteral("Method not found."));
    const auto arguments = params.value("arguments");
    if (!params.value("name").isString() ||
        (!arguments.isUndefined() && (!arguments.isObject() || !arguments.toObject().isEmpty())))
        return failure(id, -32602, QStringLiteral("Devour tools take no arguments."));
    const auto operation = mods.operation(params.value("name").toString());
    if (operation == "status") {
        return toolResult(id, {{"online", app.online()}, {"busy", app.busy()},
            {"stopping", app.stopping()}, {"profile_ready", app.clientProfileReady()},
            {"active_entry", app.activeEntryCode()}, {"protocol", app.activeProtocol()},
            {"source", app.poolSourceActive() ? "saved_keys" : "subscription"}});
    }
    if (operation == "catalog") return toolResult(id, directory(app));
    if (operation == "exit_check") return toolResult(id, exitCheck(app));
    if (operation == "route_smoke") return toolResult(id, routeSmoke(app));
    if (operation == "open_catalog") {
        emit mods.openCatalogRequested();
        return toolResult(id, {{"opened", true}});
    }
    return failure(id, -32602, QStringLiteral("Unknown Devour tool."));
}

QJsonObject relay(const QString& guiScope, const QJsonObject& request)
{
    const auto id = request.value("id");
    const auto unavailable = [&] {
        return failure(id, -32001, QStringLiteral("Open Devour and enable an installed MCP mod in Settings > Mods."));
    };
    if (guiScope.isEmpty()) return unavailable();
    QLocalSocket peer;
    peer.setReadBufferSize(ResponseLimit);
    QElapsedTimer timer;
    timer.start();
    const auto remaining = [&] { return qMax(0, TimeoutMs - static_cast<int>(timer.elapsed())); };
    if (!connectLocal(peer, endpoint(guiScope), remaining())) return unavailable();
    const auto bytes = wire(request);
    if (peer.write(bytes) != bytes.size()) return unavailable();
    while (peer.bytesToWrite() > 0) {
        if (remaining() == 0 || !peer.waitForBytesWritten(remaining())) return unavailable();
    }
    while (!peer.canReadLine() && peer.bytesAvailable() < ResponseLimit &&
        remaining() > 0 && peer.waitForReadyRead(remaining())) {}
    if (!peer.canReadLine()) return unavailable();
    const auto response = QJsonDocument::fromJson(peer.readLine(ResponseLimit)).object();
    if (response.value("id") != id || response.value("jsonrpc") != "2.0" ||
        (!response.contains("result") && !response.contains("error"))) return unavailable();
    return response;
}

} // namespace

AgentMcp::AgentMcp(const QString& guiScope, ModManager& mods, const ApplicationController& application)
{
    const auto name = endpoint(guiScope);
    if (name.isEmpty()) return;
    setSocketOptions(QLocalServer::UserAccessOption);
    setMaxPendingConnections(8);
    // The GUI instance already owns this scope. Remove only its stale agent socket.
    QLocalServer::removeServer(name);
    if (!listen(name)) return;
    const auto active = std::make_shared<int>(0);
    connect(this, &QLocalServer::newConnection, this, [this, &mods, &application, active] {
        while (auto* peer = nextPendingConnection()) {
            if (*active >= 8) { peer->deleteLater(); continue; }
#ifdef _WIN32
            const auto pipe = reinterpret_cast<HANDLE>(peer->socketDescriptor());
            ULONG clientId = 0, clientSession = 0;
            if (!GetNamedPipeClientProcessId(pipe, &clientId) || !GetNamedPipeClientSessionId(pipe, &clientSession) ||
                !sameUserAndSession(clientId, clientSession)) {
                peer->deleteLater();
                continue;
            }
#else
            if (!sameUser(*peer)) { peer->deleteLater(); continue; }
#endif
            ++*active;
            peer->setReadBufferSize(RequestLimit + 1);
            connect(peer, &QLocalSocket::disconnected, peer, &QObject::deleteLater);
            connect(peer, &QObject::destroyed, this, [active] { --*active; });
            QTimer::singleShot(TimeoutMs, peer, [peer] { peer->abort(); peer->deleteLater(); });
            const auto handled = std::make_shared<bool>(false);
            const auto consume = [peer, &mods, &application, handled] {
                if (*handled) return;
                if (!peer->canReadLine() && peer->bytesAvailable() <= RequestLimit) return;
                *handled = true;
                const auto line = peer->readLine(RequestLimit + 1);
                const auto request = QJsonDocument::fromJson(line).object();
                if (!line.endsWith('\n') || request.value("jsonrpc") != "2.0" ||
                    (!request.value("id").isString() && !request.value("id").isDouble())) {
                    peer->abort();
                    peer->deleteLater();
                    return;
                }
                auto bytes = wire(dispatch(request, mods, application));
                if (bytes.size() >= ResponseLimit)
                    bytes = wire(failure(request.value("id"), -32002, QStringLiteral("Devour response is too large.")));
                peer->write(bytes);
                // On Windows the client closes after reading the reply. A
                // server close can race that read even after Qt writes the
                // bytes. The peer timer still bounds an abandoned request.
#ifndef _WIN32
                peer->disconnectFromServer();
#endif
            };
            connect(peer, &QLocalSocket::readyRead, peer, consume);
            if (peer->bytesAvailable()) QTimer::singleShot(0, peer, consume);
        }
    });
}

int runAgentMcp(const QString& guiScope, const QString& version)
{
    bool initialized = false;
    std::array<char, RequestLimit + 1> buffer{};
    while (std::fgets(buffer.data(), static_cast<int>(buffer.size()), stdin)) {
        QByteArray line(buffer.data());
        if (!line.endsWith('\n')) return 2;
        const auto document = QJsonDocument::fromJson(line);
        const auto request = document.object();
        const auto method = request.value("method").toString();
        const auto id = request.value("id");
        QJsonObject response;
        if (document.isNull()) {
            response = failure(QJsonValue::Null, -32700, QStringLiteral("Invalid JSON."));
        } else if (request.value("jsonrpc") != "2.0" || method.isEmpty() ||
            (!id.isUndefined() && !id.isString() && !id.isDouble()) ||
            (request.contains("params") && !request.value("params").isObject())) {
            response = failure(QJsonValue::Null, -32600, QStringLiteral("Invalid request."));
        } else if (id.isUndefined()) {
            continue;
        } else if (method == "initialize") {
            if (initialized || !request.value("params").toObject().value("protocolVersion").isString()) {
                response = failure(id, -32602, QStringLiteral("Invalid initialization."));
            } else {
                response = relay(guiScope, {{"jsonrpc", "2.0"}, {"id", id}, {"method", "devour/modReady"}});
                if (response.contains("result")) {
                    initialized = true;
                    const auto requested = request.value("params").toObject().value("protocolVersion").toString();
                    const auto negotiated = requested == "2025-06-18" ? requested : Protocol;
                    response = result(id, {{"protocolVersion", negotiated}, {"capabilities", QJsonObject{{"tools", QJsonObject{}}}},
                        {"serverInfo", QJsonObject{{"name", "devour"}, {"version", version}}}});
                }
            }
        } else if (method == "ping") {
            response = result(id, {});
        } else if (!initialized) {
            response = failure(id, -32002, QStringLiteral("Initialize the Devour MCP session first."));
        } else if (method == "tools/list" || method == "tools/call") {
            response = relay(guiScope, request);
        } else {
            response = failure(id, -32601, QStringLiteral("Method not found."));
        }
        const auto bytes = wire(response);
        if (std::fwrite(bytes.constData(), 1, bytes.size(), stdout) != static_cast<size_t>(bytes.size()) ||
            std::fflush(stdout) != 0) return 1;
    }
    return std::ferror(stdin) ? 1 : 0;
}

} // namespace devour::app
