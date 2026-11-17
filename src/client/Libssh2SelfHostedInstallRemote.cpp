#include "client/Libssh2SelfHostedInstallRemote.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <libssh2.h>

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <utility>

namespace devour::client {
namespace {

using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;
#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket InvalidSocket = INVALID_SOCKET;
void closeSocket(const Socket socket) noexcept { closesocket(socket); }
bool pendingSocketError() noexcept
{
    const auto error = WSAGetLastError();
    return error == WSAEWOULDBLOCK || error == WSAEINPROGRESS;
}
#else
using Socket = int;
constexpr Socket InvalidSocket = -1;
void closeSocket(const Socket socket) noexcept { ::close(socket); }
bool pendingSocketError() noexcept { return errno == EINPROGRESS || errno == EWOULDBLOCK; }
#endif

struct SshRuntime {
    bool ready{false};
    SshRuntime()
    {
#ifdef _WIN32
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return;
#endif
        ready = libssh2_init(0) == 0;
    }
    ~SshRuntime()
    {
        if (ready) libssh2_exit();
#ifdef _WIN32
        WSACleanup();
#endif
    }
};

bool live(const std::stop_token stop, const Deadline deadline) noexcept
{
    return !stop.stop_requested() && Clock::now() < deadline;
}

bool waitSocket(const Socket socket, const bool read, const bool write,
    const std::stop_token stop, const Deadline deadline) noexcept
{
    while (live(stop, deadline)) {
        fd_set readSet;
        fd_set writeSet;
        FD_ZERO(&readSet);
        FD_ZERO(&writeSet);
        if (read) FD_SET(socket, &readSet);
        if (write) FD_SET(socket, &writeSet);
        timeval interval{0, 100000};
#ifdef _WIN32
        const auto result = select(0, &readSet, &writeSet, nullptr, &interval);
#else
        const auto result = select(socket + 1, &readSet, &writeSet, nullptr, &interval);
#endif
        if (result > 0) return live(stop, deadline);
        if (result < 0) return false;
    }
    return false;
}

class NativeSshSession final : public ISelfHostedInstallSshSession {
public:
    ~NativeSshSession() override { close(); }

    SelfHostedInstallHost connect(const std::string_view ipv4, const std::uint16_t port,
        const std::stop_token stop, const std::chrono::seconds budget) override
    {
        close();
        static const SshRuntime runtime;
        const auto deadline = Clock::now() + budget;
        if (!runtime.ready || !live(stop, deadline) || ipv4.empty() ||
            ipv4.size() > 15U || port == 0U) return {};
        sockaddr_in target{};
        target.sin_family = AF_INET;
        target.sin_port = htons(port);
        const std::string address(ipv4);
        if (inet_pton(AF_INET, address.c_str(), &target.sin_addr) != 1) return {};
        socket_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (socket_ == InvalidSocket) return {};
#ifdef _WIN32
        u_long nonblocking = 1UL;
        if (ioctlsocket(socket_, FIONBIO, &nonblocking) != 0) return failedConnect();
#else
        const auto flags = fcntl(socket_, F_GETFL, 0);
        if (flags < 0 || fcntl(socket_, F_SETFL, flags | O_NONBLOCK) != 0) return failedConnect();
#endif
        if (::connect(socket_, reinterpret_cast<const sockaddr*>(&target), sizeof(target)) != 0) {
            if (!pendingSocketError() || !waitSocket(socket_, false, true, stop, deadline)) {
                return failedConnect();
            }
            int error = 0;
#ifdef _WIN32
            int length = sizeof(error);
            if (getsockopt(socket_, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length) != 0 || error != 0) {
#else
            socklen_t length = sizeof(error);
            if (getsockopt(socket_, SOL_SOCKET, SO_ERROR, &error, &length) != 0 || error != 0) {
#endif
                return failedConnect();
            }
        }
        session_ = libssh2_session_init();
        if (!session_) return failedConnect();
        libssh2_session_set_blocking(session_, 0);
        int result = 0;
        do {
            if (!live(stop, deadline)) return failedConnect();
            result = libssh2_session_handshake(session_, socket_);
            if (result == LIBSSH2_ERROR_EAGAIN && !wait(stop, deadline)) return failedConnect();
        } while (result == LIBSSH2_ERROR_EAGAIN);
        if (result != 0) return failedConnect();
        const auto* digest = libssh2_hostkey_hash(session_, LIBSSH2_HOSTKEY_HASH_SHA256);
        if (!digest) return failedConnect();
        SelfHostedInstallHost host{.connected = true};
        std::memcpy(host.fingerprint.data(), digest, host.fingerprint.size());
        return host;
    }

    bool authenticate(const std::string_view login, const profile::SecretBytes& password,
        const std::stop_token stop, const std::chrono::seconds budget) override
    {
        if (!session_ || login.empty() || login.size() > 32U || password.size() == 0U ||
            password.size() > MaximumSelfHostedSshPasswordBytes) return false;
        const auto deadline = Clock::now() + budget;
        int result = 0;
        do {
            if (!live(stop, deadline)) { close(); return false; }
            result = libssh2_userauth_password_ex(session_, login.data(),
                static_cast<unsigned int>(login.size()),
                reinterpret_cast<const char*>(password.bytes().data()),
                static_cast<unsigned int>(password.size()), nullptr);
            if (result == LIBSSH2_ERROR_EAGAIN && !wait(stop, deadline)) { close(); return false; }
        } while (result == LIBSSH2_ERROR_EAGAIN);
        return result == 0;
    }

    SelfHostedSshCommandReply execute(const QByteArray& command,
        const std::stop_token stop, const std::chrono::seconds budget) override
    { return executeWithInput(command, {}, stop, budget); }

    SelfHostedSshCommandReply executeWithInput(const QByteArray& command, const QByteArray& input,
        const std::stop_token stop, const std::chrono::seconds budget) override
    {
        SelfHostedSshCommandReply reply;
        if (!session_ || command.isEmpty() || command.size() > 128 * 1024 ||
            input.size() > 2 * 1024 * 1024) return reply;
        const auto deadline = Clock::now() + budget;
        LIBSSH2_CHANNEL* channel = nullptr;
        do {
            if (!live(stop, deadline)) { close(); return {}; }
            channel = libssh2_channel_open_session(session_);
            if (!channel && (libssh2_session_last_errno(session_) != LIBSSH2_ERROR_EAGAIN ||
                    !wait(stop, deadline))) { close(); return {}; }
        } while (!channel);
        activeChannel_ = channel;
        int result = 0;
        do {
            if (!live(stop, deadline)) { close(); return {}; }
            result = libssh2_channel_process_startup(channel, "exec", 4U,
                command.constData(), static_cast<unsigned int>(command.size()));
            if (result == LIBSSH2_ERROR_EAGAIN && !wait(stop, deadline)) { close(); return {}; }
        } while (result == LIBSSH2_ERROR_EAGAIN);
        if (result != 0) { close(); return {}; }
        commandStarted_ = true;
        qsizetype sent = 0;
        while (sent < input.size()) {
            if (!live(stop, deadline)) { close(); return {}; }
            const auto count = libssh2_channel_write_ex(channel, 0, input.constData() + sent,
                static_cast<std::size_t>(input.size() - sent));
            if (count > 0) sent += static_cast<qsizetype>(count);
            else if (count != LIBSSH2_ERROR_EAGAIN || !wait(stop, deadline)) { close(); return {}; }
        }
        do {
            if (!live(stop, deadline)) { close(); return {}; }
            result = libssh2_channel_send_eof(channel);
            if (result == LIBSSH2_ERROR_EAGAIN && !wait(stop, deadline)) { close(); return {}; }
        } while (result == LIBSSH2_ERROR_EAGAIN);
        if (result != 0) { close(); return {}; }
        std::array<char, 4096> buffer{};
        qsizetype discarded = 0;
        while (live(stop, deadline)) {
            bool progressed = false;
            for (int stream = 0; stream < 2; ++stream) {
                const auto count = libssh2_channel_read_ex(channel, stream, buffer.data(), buffer.size());
                if (count > 0) {
                    progressed = true;
                    if (stream == 0) {
                        if (reply.standardOutput.size() + count > MaximumSelfHostedInstallerReplyBytes) {
                            wipe(reply.standardOutput); close(); return {};
                        }
                        reply.standardOutput.append(buffer.data(), static_cast<qsizetype>(count));
                    } else {
                        discarded += static_cast<qsizetype>(count);
                        if (discarded > MaximumSelfHostedInstallerReplyBytes) {
                            wipe(reply.standardOutput); close(); return {};
                        }
                    }
                    std::fill(buffer.begin(), buffer.end(), '\0');
                } else if (count < 0 && count != LIBSSH2_ERROR_EAGAIN) {
                    wipe(reply.standardOutput); close(); return {};
                }
            }
            if (libssh2_channel_eof(channel) != 0 && !progressed) break;
            if (!progressed && !wait(stop, deadline)) {
                wipe(reply.standardOutput); close(); return {};
            }
        }
        if (!live(stop, deadline)) { wipe(reply.standardOutput); close(); return {}; }
        do {
            result = libssh2_channel_close(channel);
            if (result == LIBSSH2_ERROR_EAGAIN && !wait(stop, deadline)) {
                wipe(reply.standardOutput); close(); return {};
            }
        } while (result == LIBSSH2_ERROR_EAGAIN);
        if (result != 0) { wipe(reply.standardOutput); close(); return {}; }
        reply.exitCode = libssh2_channel_get_exit_status(channel);
        activeChannel_ = nullptr;
        commandStarted_ = false;
        do {
            result = libssh2_channel_free(channel);
            if (result == LIBSSH2_ERROR_EAGAIN && !wait(stop, deadline)) {
                wipe(reply.standardOutput); close(); return {};
            }
        } while (result == LIBSSH2_ERROR_EAGAIN);
        if (result != 0) { wipe(reply.standardOutput); close(); return {}; }
        reply.completed = true;
        return reply;
    }

    void close() noexcept override
    {
        // Best effort only: SSH servers may ignore signals. The UI therefore
        // always reports possible partial changes after installation starts.
        if (session_ && activeChannel_ && commandStarted_) {
            libssh2_channel_signal_ex(activeChannel_, "TERM", 4U);
        }
        activeChannel_ = nullptr;
        commandStarted_ = false;
        // Shutdown prevents teardown waiting on a silent peer. Keep ownership
        // until session_free finishes so another thread cannot reuse its fd.
        if (socket_ != InvalidSocket) {
#ifdef _WIN32
            shutdown(socket_, SD_BOTH);
#else
            shutdown(socket_, SHUT_RDWR);
#endif
        }
        if (session_) {
            libssh2_session_set_timeout(session_, 100L);
            libssh2_session_set_blocking(session_, 1);
            libssh2_session_free(session_);
            session_ = nullptr;
        }
        if (socket_ != InvalidSocket) { closeSocket(socket_); socket_ = InvalidSocket; }
    }

private:
    static void wipe(QByteArray& value) noexcept
    {
        std::fill(value.begin(), value.end(), '\0');
        value.clear();
    }
    SelfHostedInstallHost failedConnect() noexcept { close(); return {}; }
    bool wait(const std::stop_token stop, const Deadline deadline) const noexcept
    {
        const auto directions = libssh2_session_block_directions(session_);
        return waitSocket(socket_, directions == 0 || (directions & LIBSSH2_SESSION_BLOCK_INBOUND) != 0,
            (directions & LIBSSH2_SESSION_BLOCK_OUTBOUND) != 0, stop, deadline);
    }
    Socket socket_{InvalidSocket};
    LIBSSH2_SESSION* session_{nullptr};
    LIBSSH2_CHANNEL* activeChannel_{nullptr};
    bool commandStarted_{false};
};

QByteArray encodedPlan(const SelfHostedInstallPlan& plan)
{
    QJsonArray selections;
    for (const auto& selection : plan.selections) {
        selections.append(QJsonObject{{"protocol", static_cast<int>(selection.protocol)},
            {"port", static_cast<int>(selection.port)}});
    }
    QJsonObject object{{"schema", 1}, {"ipv4", QString::fromStdString(plan.ipv4)},
        {"sshPort", static_cast<int>(plan.sshPort)}, {"domain", QString::fromStdString(plan.domain).toLower()},
        {"selections", selections}};
    if (plan.mode == SelfHostedInstallMode::PreparedWireGuardLan) {
        object.insert("mode", "prepared_wireguard_lan");
        object.insert("deploymentId", QString::fromStdString(plan.serverId));
        object.insert("entryCode", QString::fromStdString(plan.entryCode));
        object.insert("enableDefaultIsolation", plan.enableDefaultIsolation);
    }
    return QJsonDocument(object).toJson(QJsonDocument::Compact).toBase64();
}

QByteArray preparedCommand(const QByteArray& script, const char* operation, const QByteArray& plan)
{
    QByteArray command = "if [ ! -x /usr/bin/python3 ]; then printf '{\"schema\":1,\"prerequisite\":\"python\"}'; exit 0; fi\n";
    command += "if [ ! -x /usr/bin/timeout ]; then printf '{\"schema\":1,\"prerequisite\":\"tools\"}'; exit 0; fi\n";
    command += "exec /usr/bin/timeout --signal=TERM --kill-after=5s ";
    command += std::string_view(operation) == "preflight" ? "25s" : "570s";
    command += " /usr/bin/python3 -B -c 'exec(__import__(\"base64\").b64decode(\"";
    command += script.toBase64();
    command += "\"))' ";
    command += operation;
    command += ' ';
    command += plan;
    return command;
}

std::optional<SelfHostedPreparedServer> preparedServer(const QJsonObject& object,
    const SelfHostedInstallPlan& plan)
{
    const auto publicKey = object.value("serverPublicKey").toString().toLatin1();
    const auto decoded = QByteArray::fromBase64(publicKey, QByteArray::AbortOnBase64DecodingErrors);
    const auto port = object.value("endpointPort").toInt();
    if (decoded.size() != 32 || decoded.toBase64() != publicKey ||
        object.value("controlPort").toDouble() != 8462.0 || port < 1 || port > 65535 ||
        object.value("endpointPort").toDouble() != port || !object.value("isolationEnabled").isBool()) return {};
    SelfHostedPreparedServer server{object.value("deploymentId").toString().toStdString(),
        object.value("entryCode").toString().toStdString(), object.value("controlIpv4").toString().toStdString(),
        8462U, {}, object.value("endpointIpv4").toString().toStdString(), static_cast<std::uint16_t>(port),
        object.value("isolationEnabled").toBool()};
    std::ranges::copy(decoded, server.serverPublicKey.begin());
    return validSelfHostedPreparedServer(server, plan) ? std::optional(server) : std::nullopt;
}

std::string prerequisiteCode(const QJsonObject& object)
{
    const auto code = object.value("prerequisite").toString();
    for (const auto* fixed : {"platform", "root", "python", "cryptography", "tools", "systemd", "wg0",
             "peers", "target_conflict", "control_port", "firewall_conflict", "bundle", "binding_changed", "isolation_guard"}) {
        if (code == QLatin1String(fixed)) return fixed;
    }
    return {};
}

QByteArray preflightCommand(const SelfHostedInstallPlan& plan)
{
    // Only validated numeric ports enter this fixed read-only shell program.
    QByteArray ports;
    bool tls = false;
    for (const auto& selection : plan.selections) {
        ports += ' ';
        ports += QByteArray::number(selection.port);
        tls = tls || selection.protocol == SelfHostedInstallProtocol::Vmess ||
            selection.protocol == SelfHostedInstallProtocol::Trojan;
    }
    if (tls) ports += " 80";
    QByteArray command = R"SH(s=0;a=0;c=0;p=0;b=0
if [ -r /etc/os-release ]; then . /etc/os-release; case "$ID:$VERSION_ID" in debian:12|debian:13|ubuntu:22.04|ubuntu:24.04) s=1;; esac; fi
case "$(uname -m)" in x86_64|aarch64) b=1;; esac
[ "$(id -u)" = 0 ] && a=1
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1 && command -v awk >/dev/null 2>&1 && [ -x /usr/bin/timeout ]; then
c=1
for f in /etc/devour-self-hosted /usr/local/lib/devour-self-hosted /etc/systemd/system/devour-self-hosted-xray.service /etc/xray /usr/local/etc/xray /usr/local/bin/xray /usr/bin/xray /etc/systemd/system/xray.service /lib/systemd/system/xray.service /usr/lib/systemd/system/xray.service; do
if [ -e "$f" ] || [ -L "$f" ]; then c=0; fi
done
p=1
for port in)SH";
    command += ports;
    command += R"SH(; do
hex=$(printf '%04X' "$port")
if awk -v port="$hex" 'FNR > 1 { split($2,a,":"); if (toupper(a[2]) == port) found=1 } END { exit !found }' /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; then p=0; fi
done
fi
printf '{"schema":1,"supportedPlatform":%s,"administrativeAccess":%s,"cleanTarget":%s,"portsAvailable":%s,"approvedBundleAvailable":%s}\n' "$( [ "$s" = 1 ] && echo true || echo false )" "$( [ "$a" = 1 ] && echo true || echo false )" "$( [ "$c" = 1 ] && echo true || echo false )" "$( [ "$p" = 1 ] && echo true || echo false )" "$( [ "$b" = 1 ] && echo true || echo false )")SH";
    return command;
}

QJsonObject parseReply(SelfHostedSshCommandReply& reply)
{
    if (!reply.completed || reply.exitCode != 0 || reply.standardOutput.isEmpty() ||
        reply.standardOutput.size() > MaximumSelfHostedInstallerReplyBytes) return {};
    QJsonParseError error{};
    const auto document = QJsonDocument::fromJson(reply.standardOutput, &error);
    std::fill(reply.standardOutput.begin(), reply.standardOutput.end(), '\0');
    reply.standardOutput.clear();
    if (error.error != QJsonParseError::NoError || !document.isObject()) return {};
    const auto object = document.object();
    if (!object.value("schema").isDouble() || object.value("schema").toDouble() != 1.0) return {};
    return object;
}

} // namespace

Libssh2SelfHostedInstallRemote::Libssh2SelfHostedInstallRemote()
    : session_(std::make_unique<NativeSshSession>())
{
    QFile source(QStringLiteral(":/devour/self-hosted/install-xray.py"));
    if (source.open(QIODevice::ReadOnly) && source.size() > 0 && source.size() <= 80 * 1024) {
        installer_ = source.readAll();
    }
    QFile prepared(QStringLiteral(":/devour/self-hosted/enable-wireguard-lan.py"));
    if (prepared.open(QIODevice::ReadOnly) && prepared.size() > 0 && prepared.size() <= 80 * 1024)
        preparedInstaller_ = prepared.readAll();
    QFile bundle(QStringLiteral(":/devour/self-hosted/local-network-bundle.json.gz"));
    if (bundle.open(QIODevice::ReadOnly) && bundle.size() > 0 && bundle.size() <= 2 * 1024 * 1024)
        preparedBundle_ = bundle.readAll();
}

Libssh2SelfHostedInstallRemote::Libssh2SelfHostedInstallRemote(
    std::unique_ptr<ISelfHostedInstallSshSession> session, QByteArray embeddedInstaller,
    QByteArray preparedInstaller, QByteArray preparedBundle)
    : session_(std::move(session)), installer_(std::move(embeddedInstaller)),
      preparedInstaller_(std::move(preparedInstaller)), preparedBundle_(std::move(preparedBundle))
{
}

Libssh2SelfHostedInstallRemote::~Libssh2SelfHostedInstallRemote() { close(); }

SelfHostedInstallHost Libssh2SelfHostedInstallRemote::connect(const std::string_view ipv4,
    const std::uint16_t port, const std::stop_token stop, const std::chrono::seconds budget)
{
    close();
    if (!session_ || stop.stop_requested() || budget <= std::chrono::seconds::zero()) return {};
    const auto host = session_->connect(ipv4, port, stop, budget);
    if (host.connected) { connected_ = true; ipv4_ = ipv4; port_ = port; }
    return host;
}

bool Libssh2SelfHostedInstallRemote::authenticate(const std::string_view login,
    const profile::SecretBytes& password, const std::stop_token stop,
    const std::chrono::seconds budget)
{
    if (!session_ || !connected_ || authenticated_ || stop.stop_requested() ||
        budget <= std::chrono::seconds::zero()) return false;
    authenticated_ = session_->authenticate(login, password, stop, budget);
    if (authenticated_) login_ = login;
    return authenticated_;
}

bool Libssh2SelfHostedInstallRemote::matchesConnection(const SelfHostedInstallPlan& plan) const noexcept
{
    return authenticated_ && plan.ipv4 == ipv4_ && plan.sshPort == port_ && plan.login == login_ &&
        validSelfHostedInstallPlan(plan);
}

SelfHostedInstallPreflight Libssh2SelfHostedInstallRemote::preflight(
    const SelfHostedInstallPlan& plan, const std::stop_token stop, const std::chrono::seconds budget)
{
    preflightAccepted_ = false;
    approvedPlan_.clear();
    approvedServer_.reset();
    if (plan.mode == SelfHostedInstallMode::PreparedWireGuardLan) {
        if (!session_ || !matchesConnection(plan) || preparedInstaller_.isEmpty() ||
            preparedInstaller_.size() > 80 * 1024 || preparedBundle_.isEmpty() ||
            preparedBundle_.size() > 2 * 1024 * 1024 || stop.stop_requested() ||
            budget <= std::chrono::seconds::zero()) return {};
        auto reply = session_->executeWithInput(preparedCommand(preparedInstaller_, "preflight", encodedPlan(plan)),
            preparedBundle_, stop, budget);
        if (stop.stop_requested()) return {};
        const auto object = parseReply(reply);
        SelfHostedInstallPreflight checks{object.value("supportedPlatform").toBool(),
            object.value("administrativeAccess").toBool(), object.value("cleanTarget").toBool(),
            object.value("portsAvailable").toBool(), object.value("approvedBundleAvailable").toBool()};
        checks.preparedServer = preparedServer(object.value("server").toObject(), plan);
        checks.preparedWireGuardReady = object.value("preparedWireGuardReady").toBool() && checks.preparedServer.has_value();
        checks.prerequisite = prerequisiteCode(object);
        preflightAccepted_ = checks.supportedPlatform && checks.administrativeAccess && checks.cleanTarget &&
            checks.portsAvailable && checks.approvedBundleAvailable && checks.preparedWireGuardReady;
        if (preflightAccepted_) { approvedPlan_ = encodedPlan(plan); approvedServer_ = checks.preparedServer; }
        return checks;
    }
    if (!session_ || !matchesConnection(plan) || installer_.isEmpty() || installer_.size() > 80 * 1024 ||
        stop.stop_requested() || budget <= std::chrono::seconds::zero()) return {};
    auto reply = session_->execute(preflightCommand(plan), stop, budget);
    if (stop.stop_requested()) return {};
    const auto object = parseReply(reply);
    const SelfHostedInstallPreflight checks{object.value("supportedPlatform").toBool(),
        object.value("administrativeAccess").toBool(), object.value("cleanTarget").toBool(),
        object.value("portsAvailable").toBool(), object.value("approvedBundleAvailable").toBool()};
    preflightAccepted_ = checks.supportedPlatform && checks.administrativeAccess && checks.cleanTarget &&
        checks.portsAvailable && checks.approvedBundleAvailable;
    if (preflightAccepted_) approvedPlan_ = encodedPlan(plan);
    return checks;
}

SelfHostedInstallReply Libssh2SelfHostedInstallRemote::install(const SelfHostedInstallPlan& plan,
    const std::stop_token stop, const std::chrono::seconds budget)
{
    if (!session_ || !matchesConnection(plan) || !preflightAccepted_ || approvedPlan_ != encodedPlan(plan) ||
        stop.stop_requested() || budget <= std::chrono::seconds::zero()) return {};
    preflightAccepted_ = false;
    if (plan.mode == SelfHostedInstallMode::PreparedWireGuardLan) {
        const auto server = *approvedServer_;
        const auto key = QByteArray(reinterpret_cast<const char*>(server.serverPublicKey.data()), 32).toBase64();
        auto boundPlan = QJsonDocument::fromJson(QByteArray::fromBase64(approvedPlan_)).object();
        boundPlan.insert("expectedServer", QJsonObject{{"deploymentId", QString::fromStdString(server.deploymentId)},
            {"entryCode", QString::fromStdString(server.entryCode)}, {"controlIpv4", QString::fromStdString(server.controlIpv4)},
            {"controlPort", 8462}, {"serverPublicKey", QString::fromLatin1(key)},
            {"endpointIpv4", QString::fromStdString(server.endpointIpv4)}, {"endpointPort", server.endpointPort},
            {"isolationEnabled", server.isolationEnabled}});
        const auto encoded = QJsonDocument(boundPlan).toJson(QJsonDocument::Compact).toBase64();
        auto reply = session_->executeWithInput(preparedCommand(preparedInstaller_, "install", encoded),
            preparedBundle_, stop, budget);
        if (stop.stop_requested()) return {};
        const auto object = parseReply(reply);
        const auto installedServer = preparedServer(object.value("server").toObject(), plan);
        if (!object.value("completed").toBool() || !installedServer || installedServer != approvedServer_ ||
            object.contains("keys")) return {};
        SelfHostedInstallReply installed;
        installed.completed = true;
        installed.preparedServer = installedServer;
        return installed;
    }
    // Base64 is the only variable shell input. The password is used exclusively
    // by libssh2_userauth_password_ex and never enters a command or environment.
    QByteArray command = R"SH(exec /usr/bin/timeout --signal=TERM --kill-after=5s 570s /bin/sh -s <<'DEVOUR_SELF_HOSTED_INSTALLER'
set -eu
if ! command -v python3 >/dev/null 2>&1; then
export DEBIAN_FRONTEND=noninteractive
if ! (apt-get -o Acquire::Retries=0 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 update && apt-get -o DPkg::Lock::Timeout=30 -y --no-install-recommends install python3 ca-certificates) >/dev/null 2>&1; then
printf '{"schema":1,"completed":false,"error":"bootstrap_failed","changed":true}\n'; exit 1
fi
fi
exec python3 -c 'exec(__import__("base64").b64decode(")SH";
    command += installer_.toBase64();
    command += "\"))' install ";
    command += approvedPlan_;
    command += "\nDEVOUR_SELF_HOSTED_INSTALLER\n";
    auto reply = session_->execute(command, stop, budget);
    if (stop.stop_requested()) return {};
    const auto object = parseReply(reply);
    if (!object.value("completed").toBool() || !object.value("keys").isArray()) return {};
    const auto keys = object.value("keys").toArray();
    if (keys.size() != static_cast<qsizetype>(plan.selections.size()) || keys.size() > 4) return {};
    SelfHostedInstallReply installed;
    std::array<bool, 5> received{};
    for (const auto& value : keys) {
        if (!value.isObject()) return {};
        const auto key = value.toObject();
        const auto protocol = key.value("protocol").toInt();
        if (!key.value("protocol").isDouble() || key.value("protocol").toDouble() != protocol ||
            protocol < 1 || protocol > 4 || received[static_cast<std::size_t>(protocol)] ||
            !key.value("shareLink").isString()) return {};
        const auto selected = std::ranges::find_if(plan.selections, [&](const auto& selection) {
            return static_cast<int>(selection.protocol) == protocol;
        });
        if (selected == plan.selections.end()) return {};
        auto link = key.value("shareLink").toString().toUtf8();
        if (link.isEmpty() || link.size() > 16 * 1024 || link.contains('\0') || link.contains('\n') || link.contains('\r')) return {};
        std::vector<std::uint8_t> bytes(link.begin(), link.end());
        std::fill(link.begin(), link.end(), '\0');
        installed.keys.push_back({static_cast<SelfHostedInstallProtocol>(protocol), profile::SecretBytes(std::move(bytes))});
        received[static_cast<std::size_t>(protocol)] = true;
    }
    installed.completed = true;
    return installed;
}

void Libssh2SelfHostedInstallRemote::close() noexcept
{
    if (session_) session_->close();
    connected_ = false;
    authenticated_ = false;
    preflightAccepted_ = false;
    ipv4_.clear();
    login_.clear();
    port_ = 0U;
    approvedPlan_.clear();
    approvedServer_.reset();
}

} // namespace devour::client
