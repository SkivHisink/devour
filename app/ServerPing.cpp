#include "ServerPing.h"

#ifdef Q_OS_WIN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#endif

#include <QFileInfo>
#include <QFutureWatcher>
#include <QHostAddress>
#include <QHostInfo>
#include <QPromise>
#include <QRegularExpression>
#include <QSet>
#include <QThreadPool>
#include <QTimer>
#include <QtEndian>
#include <QtMath>
#if QT_CONFIG(process)
#include <QProcess>
#endif

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <utility>

namespace devour {
namespace {

constexpr int NoResponse = -1;
constexpr int DnsTimeoutMs = 1800;
constexpr int PingTimeoutMs = 1400;
constexpr qsizetype MaxConcurrentProbes = 6;
constexpr qsizetype MaxTargetsPerBatch = 64;

bool normalizePublicAddress(QHostAddress& address)
{
    if (!address.scopeId().isEmpty()) return false;
    bool isIpv4 = false;
    const quint32 ipv4 = address.toIPv4Address(&isIpv4);
    if (isIpv4) {
        struct Prefix { quint32 network; unsigned length; };
        // IANA special-use ranges, including IPv4-mapped private IPv6 targets.
        static constexpr Prefix excluded[] = {
            {0x00000000U, 8}, {0x0a000000U, 8}, {0x64400000U, 10},
            {0x7f000000U, 8}, {0xa9fe0000U, 16}, {0xac100000U, 12},
            {0xc0000000U, 24}, {0xc0000200U, 24}, {0xc0586300U, 24},
            {0xc0a80000U, 16}, {0xc6120000U, 15}, {0xc6336400U, 24},
            {0xcb007100U, 24}, {0xe0000000U, 3},
        };
        for (const auto& range : excluded) {
            if ((ipv4 >> (32U - range.length)) == (range.network >> (32U - range.length))) {
                return false;
            }
        }
        address.setAddress(ipv4);
        return true;
    }

    if (address.protocol() != QAbstractSocket::IPv6Protocol) return false;
    const auto ipv6 = address.toIPv6Address();
    if ((ipv6[0] & 0xe0U) != 0x20U) return false;
    // Exclude protocol assignments, documentation and 6to4 from global unicast.
    return !(ipv6[0] == 0x20U && ipv6[1] == 0x01U
            && (ipv6[2] <= 0x01U || (ipv6[2] == 0x0dU && ipv6[3] == 0xb8U))) &&
        !(ipv6[0] == 0x20U && ipv6[1] == 0x02U) &&
        !(ipv6[0] == 0x3fU && ipv6[1] == 0xffU && (ipv6[2] & 0xf0U) == 0U);
}

QString absoluteDnsName(QString host)
{
    if (host.endsWith(u'.')) host.chop(1);
    if (host.size() > 253) return {};
    static const QRegularExpression labelPattern(
        QStringLiteral("\\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\z"));
    static const QRegularExpression letterPattern(QStringLiteral("[A-Za-z]"));
    const auto labels = host.split(u'.');
    if (labels.size() < 2 || !letterPattern.match(labels.back()).hasMatch() ||
        !std::all_of(labels.cbegin(), labels.cend(), [](const auto& label) {
            return labelPattern.match(label).hasMatch();
        })) {
        return {};
    }
    host = host.toLower();
    static const QStringList localOrSpecialSuffixes = {QStringLiteral("local"),
        QStringLiteral("localhost"), QStringLiteral("internal"), QStringLiteral("invalid"),
        QStringLiteral("test"), QStringLiteral("example"), QStringLiteral("onion")};
    if (localOrSpecialSuffixes.contains(labels.back(), Qt::CaseInsensitive) ||
        host == QStringLiteral("home.arpa") || host.endsWith(QStringLiteral(".home.arpa"))) {
        return {};
    }
    // Avoid expanding a server name through a local DNS search suffix.
    return host + u'.';
}

#ifdef Q_OS_WIN
int roundTripTime(const QHostAddress& address)
{
    constexpr WORD payloadSize = 8;
    std::array<char, payloadSize> payload{};
    const bool ipv6 = address.protocol() == QAbstractSocket::IPv6Protocol;
    auto handle = ipv6 ? Icmp6CreateFile() : IcmpCreateFile();
    if (handle == INVALID_HANDLE_VALUE) return NoResponse;
    const std::unique_ptr<void, decltype(&IcmpCloseHandle)> icmp(handle, IcmpCloseHandle);

    if (ipv6) {
        sockaddr_in6 source{};
        sockaddr_in6 destination{};
        source.sin6_family = AF_INET6;
        destination.sin6_family = AF_INET6;
        const auto bytes = address.toIPv6Address();
        std::memcpy(&destination.sin6_addr, bytes.c, sizeof(destination.sin6_addr));

        alignas(ICMPV6_ECHO_REPLY) std::array<char, sizeof(ICMPV6_ECHO_REPLY) + payloadSize + 8> buffer{};
        const DWORD replies = Icmp6SendEcho2(icmp.get(), nullptr, nullptr, nullptr,
            &source, &destination, payload.data(), payloadSize, nullptr,
            buffer.data(), static_cast<DWORD>(buffer.size()), PingTimeoutMs);
        if (replies == 0) return NoResponse;
        ICMPV6_ECHO_REPLY response{};
        std::memcpy(&response, buffer.data(), sizeof(response));
        return response.Status == IP_SUCCESS ? static_cast<int>(response.RoundTripTime) : NoResponse;
    }

    alignas(ICMP_ECHO_REPLY) std::array<char, sizeof(ICMP_ECHO_REPLY) + payloadSize + 8> buffer{};
    const DWORD replies = IcmpSendEcho(icmp.get(), qToBigEndian(address.toIPv4Address()),
        payload.data(), payloadSize, nullptr, buffer.data(), static_cast<DWORD>(buffer.size()),
        PingTimeoutMs);
    if (replies == 0) return NoResponse;
    ICMP_ECHO_REPLY response{};
    std::memcpy(&response, buffer.data(), sizeof(response));
    return response.Status == IP_SUCCESS ? static_cast<int>(response.RoundTripTime) : NoResponse;
}

bool canPing()
{
    return true;
}
#elif QT_CONFIG(process)
QString pingUtility([[maybe_unused]] bool ipv6)
{
#if defined(Q_OS_ANDROID)
    return QStringLiteral("/system/bin/ping");
#elif defined(Q_OS_MACOS)
    return ipv6 ? QStringLiteral("/sbin/ping6") : QStringLiteral("/sbin/ping");
#elif defined(Q_OS_LINUX)
    const QString utility = QStringLiteral("/usr/bin/ping");
    return QFileInfo(utility).isExecutable() ? utility : QStringLiteral("/bin/ping");
#else
    return {};
#endif
}

bool canPing()
{
    return QFileInfo(pingUtility(false)).isExecutable();
}

int roundTripTime(const QHostAddress& address)
{
    const QString utility = pingUtility(address.protocol() == QAbstractSocket::IPv6Protocol);
    if (!QFileInfo(utility).isExecutable()) return NoResponse;
    QProcess ping;
    QProcessEnvironment environment;
    environment.insert(QStringLiteral("LC_ALL"), QStringLiteral("C"));
    ping.setProcessEnvironment(environment);
    ping.setStandardInputFile(QProcess::nullDevice());
    ping.setStandardErrorFile(QProcess::nullDevice());
    QStringList arguments{QStringLiteral("-c"), QStringLiteral("1"), address.toString()};
#ifndef Q_OS_ANDROID
    // Android's Toybox already prints numeric addresses and has no -n switch.
    arguments.prepend(QStringLiteral("-n"));
#endif
    ping.start(utility, arguments, QIODevice::ReadOnly);
    if (!ping.waitForStarted(250)) return NoResponse;
    if (ping.state() != QProcess::NotRunning && !ping.waitForFinished(PingTimeoutMs)) {
        ping.kill();
        ping.waitForFinished(250);
        return NoResponse;
    }
    if (ping.exitStatus() != QProcess::NormalExit || ping.exitCode() != 0) return NoResponse;

    static const QRegularExpression timePattern(QStringLiteral(
        R"(\btime[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms\b)"));
    const auto reply = timePattern.match(QString::fromLatin1(ping.readAllStandardOutput()));
    bool parsed = false;
    const double milliseconds = reply.capturedView(1).toDouble(&parsed);
    return parsed && milliseconds <= PingTimeoutMs ? qRound(milliseconds) : NoResponse;
}
#else
bool canPing() { return false; }
int roundTripTime(const QHostAddress&) { return NoResponse; }
#endif

} // namespace

ServerPing::ServerPing(QObject* parent) : QObject(parent), available_(canPing()) {}

ServerPing::~ServerPing()
{
    for (const auto& probe : std::as_const(active_)) {
        if (probe.lookupId >= 0) QHostInfo::abortHostLookup(probe.lookupId);
    }
}

bool ServerPing::available() const
{
    return available_;
}

void ServerPing::measure(const QStringList& hosts)
{
    if (!available_ || running_) return;
    QSet<QString> seen;
    for (const auto& host : hosts) {
        if (seen.size() >= MaxTargetsPerBatch) break;
        if (host.isEmpty() || host.size() > 254 || seen.contains(host)) continue;
        seen.insert(host);
        queued_.enqueue(host);
    }
    running_ = !queued_.isEmpty();
    if (!results_.isEmpty()) {
        results_.clear();
        Q_EMIT resultsChanged();
    }
    if (!running_) return;
    Q_EMIT runningChanged();
    dispatch();
}

void ServerPing::dispatch()
{
    while (active_.size() < MaxConcurrentProbes && !queued_.isEmpty()) {
        const auto id = nextProbeId_++;
        const auto host = queued_.dequeue();
        active_.insert(id, Probe{host});
        startProbe(id, host);
    }
    if (running_ && active_.isEmpty() && queued_.isEmpty()) {
        running_ = false;
        Q_EMIT runningChanged();
    }
}

void ServerPing::startProbe(quint64 id, const QString& host)
{
    QHostAddress address;
    if (address.setAddress(host) && normalizePublicAddress(address)) {
        pingAddress(id, address);
        return;
    }
    const auto dnsName = address.isNull() ? absoluteDnsName(host) : QString{};
    if (dnsName.isEmpty()) {
        QTimer::singleShot(0, this, [this, id]() { complete(id, NoResponse); });
        return;
    }
    const int lookupId = QHostInfo::lookupHost(dnsName, this, [this, id](const QHostInfo& hostInfo) {
        auto probe = active_.find(id);
        if (probe == active_.end()) return;
        probe->lookupId = -1;
        for (auto address : hostInfo.addresses()) {
            if (normalizePublicAddress(address)) {
                pingAddress(id, address);
                return;
            }
        }
        complete(id, NoResponse);
    });
    if (lookupId < 0) {
        QTimer::singleShot(0, this, [this, id]() { complete(id, NoResponse); });
        return;
    }
    active_[id].lookupId = lookupId;
    QTimer::singleShot(DnsTimeoutMs, this, [this, id]() {
        const auto probe = active_.constFind(id);
        if (probe != active_.cend() && probe->lookupId >= 0) complete(id, NoResponse);
    });
}

void ServerPing::pingAddress(quint64 id, const QHostAddress& address)
{
    // Workers own their inputs and future; destroying the page just drops its watchers.
    auto* watcher = new QFutureWatcher<int>(this);
    connect(watcher, &QFutureWatcher<int>::finished, this, [this, id, watcher] {
        const int time = watcher->result();
        watcher->deleteLater();
        complete(id, time);
    });
    QPromise<int> promise;
    promise.start();
    watcher->setFuture(promise.future());
    QThreadPool::globalInstance()->start([promise = std::move(promise), address]() mutable {
        promise.addResult(roundTripTime(address));
        promise.finish();
    });
}

void ServerPing::complete(quint64 id, int milliseconds)
{
    const auto probe = active_.find(id);
    if (probe == active_.end()) return;
    if (probe->lookupId >= 0) QHostInfo::abortHostLookup(probe->lookupId);
    results_.insert(probe->host, milliseconds);
    active_.erase(probe);
    Q_EMIT resultsChanged();
    dispatch();
}

} // namespace devour
