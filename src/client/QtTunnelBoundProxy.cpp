#include "client/QtTunnelBoundProxy.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <netioapi.h>
#elif defined(__linux__) && !defined(__ANDROID__)
#include <net/if.h>
#include <sys/socket.h>
#endif

#include <QHostAddress>
#include <QHostInfo>
#include <QNetworkDatagram>
#include <QNetworkInterface>
#include <QRandomGenerator>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>
#include <QUdpSocket>

#include <algorithm>
#include <array>
#include <limits>
#include <optional>
#include <set>
#include <vector>

namespace devour::client {
namespace {

constexpr qint64 BufferLimit = 65536;
constexpr qsizetype DnsLimit = 4096;

quint16 word(const QByteArray& bytes, const qsizetype offset)
{
    return static_cast<quint16>((static_cast<unsigned char>(bytes[offset]) << 8U) |
        static_cast<unsigned char>(bytes[offset + 1]));
}

void appendWord(QByteArray& bytes, const quint16 value)
{
    bytes.append(static_cast<char>(value >> 8U));
    bytes.append(static_cast<char>(value & 255U));
}

QByteArray randomToken()
{
    QByteArray bytes;
    for (int index = 0; index < 4; ++index) {
        bytes.append(QByteArray::number(QRandomGenerator::system()->generate(), 16)
            .rightJustified(8, '0'));
    }
    return bytes;
}

bool usableAddress(const QHostAddress& address, const bool allowLoopback)
{
    if (address.protocol() == QAbstractSocket::IPv4Protocol) {
        const auto first = address.toIPv4Address() >> 24U;
        if (first == 0U || first >= 224U) { return false; }
    } else if (address.protocol() == QAbstractSocket::IPv6Protocol) {
        const auto bytes = address.toIPv6Address();
        const bool firstTenZero = std::all_of(bytes.c, bytes.c + 10,
            [](const auto value) { return value == 0; });
        // Do not allow Qt/the native stack to reinterpret an IPv6 socket as
        // IPv4 after only IPV6_UNICAST_IF has been bound and verified.
        if (firstTenZero && ((bytes[10] == 0xffU && bytes[11] == 0xffU) ||
                (bytes[10] == 0U && bytes[11] == 0U && !allowLoopback))) { return false; }
    }
    return !address.isNull() && !address.isMulticast() &&
        address != QHostAddress::AnyIPv4 && address != QHostAddress::AnyIPv6 &&
        address != QHostAddress::Broadcast && !address.isLinkLocal() &&
        (allowLoopback || !address.isLoopback());
}

// Compression pointers may only refer backwards. Both repeated positions and
// excessive labels are rejected, including cycles hidden behind nested pointers.
std::optional<QByteArray> readName(const QByteArray& bytes, qsizetype& cursor)
{
    QByteArray name;
    qsizetype position = cursor;
    bool jumped = false;
    std::set<qsizetype> visited;
    for (unsigned labels = 0; labels < 128U; ++labels) {
        if (position >= bytes.size() || !visited.insert(position).second) {
            return std::nullopt;
        }
        const auto length = static_cast<unsigned char>(bytes[position]);
        if ((length & 0xc0U) == 0xc0U) {
            if (position + 1 >= bytes.size()) { return std::nullopt; }
            const qsizetype target = word(bytes, position) & 0x3fffU;
            if (target < 12 || target >= position) { return std::nullopt; }
            if (!jumped) { cursor = position + 2; }
            position = target;
            jumped = true;
            continue;
        }
        if (length > 63U || position + 1 + length > bytes.size()) {
            return std::nullopt;
        }
        ++position;
        if (length == 0U) {
            if (!jumped) { cursor = position; }
            return name;
        }
        if (!name.isEmpty()) { name.append('.'); }
        const QByteArray label = bytes.mid(position, length);
        if (!std::ranges::all_of(label, [](const char value) {
                const auto c = static_cast<unsigned char>(value);
                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-';
            })) { return std::nullopt; }
        name.append(label.toLower());
        if (name.size() > 253) { return std::nullopt; }
        position += length;
    }
    return std::nullopt;
}

struct DnsAnswer {
    QByteArray owner;
    QByteArray alias;
    QHostAddress address;
};

std::optional<QList<QHostAddress>> dnsAddresses(const QByteArray& bytes,
    const QByteArray& query, const QByteArray& host, const quint16 queryType, bool& refused)
{
    if (bytes.size() < 12 || bytes.size() > DnsLimit || query.size() < 12 ||
        word(bytes, 0) != word(query, 0) ||
        // QR, standard opcode, no truncation, reserved Z zero, successful RCODE.
        (word(bytes, 2) & 0xfa40U) != 0x8000U || word(bytes, 4) != 1U ||
        word(bytes, 6) > 32U || word(bytes, 8) > 32U || word(bytes, 10) > 32U) {
        return std::nullopt;
    }
    qsizetype cursor = 12;
    const auto question = readName(bytes, cursor);
    if (!question || *question != host || cursor + 4 > bytes.size() ||
        word(bytes, cursor) != queryType || word(bytes, cursor + 2) != 1U) {
        return std::nullopt;
    }
    cursor += 4;
    if ((word(bytes, 2) & 0x000fU) != 0U) {
        // Only a response bound to the actual query can advance the signed
        // resolver queue. No addresses from a refused response are accepted.
        refused = true;
        return QList<QHostAddress>{};
    }
    std::vector<DnsAnswer> answers;
    const unsigned answerCount = word(bytes, 6);
    const unsigned total = answerCount + word(bytes, 8) + word(bytes, 10);
    for (unsigned index = 0; index < total; ++index) {
        const auto owner = readName(bytes, cursor);
        if (!owner || cursor + 10 > bytes.size()) { return std::nullopt; }
        const quint16 type = word(bytes, cursor);
        const quint16 klass = word(bytes, cursor + 2);
        const qsizetype size = word(bytes, cursor + 8);
        cursor += 10;
        if (cursor + size > bytes.size()) { return std::nullopt; }
        if (index < answerCount && klass == 1U) {
            DnsAnswer answer{.owner = *owner};
            if (type == 5U) {
                qsizetype aliasCursor = cursor;
                const auto alias = readName(bytes, aliasCursor);
                if (!alias || alias->isEmpty() || aliasCursor != cursor + size) {
                    return std::nullopt;
                }
                answer.alias = *alias;
                answers.push_back(std::move(answer));
            } else if (type == queryType) {
                if (type == 1U && size == 4) {
                    answer.address = QHostAddress((static_cast<quint32>(word(bytes, cursor)) << 16U) |
                        word(bytes, cursor + 2));
                } else if (type == 28U && size == 16) {
                    Q_IPV6ADDR ipv6{};
                    for (qsizetype byte = 0; byte < 16; ++byte) {
                        ipv6[byte] = static_cast<quint8>(bytes[cursor + byte]);
                    }
                    answer.address = QHostAddress(ipv6);
                } else { return std::nullopt; }
                answers.push_back(std::move(answer));
            }
        }
        cursor += size;
    }
    if (cursor != bytes.size()) { return std::nullopt; }
    QByteArray current = host;
    std::set<QByteArray> visited;
    for (unsigned depth = 0; depth < 16U; ++depth) {
        if (!visited.insert(current).second) { return std::nullopt; }
        QList<QHostAddress> addresses;
        QByteArray alias;
        for (const auto& answer : answers) {
            if (answer.owner != current) { continue; }
            if (!answer.alias.isEmpty()) {
                if (!alias.isEmpty() && alias != answer.alias) { return std::nullopt; }
                alias = answer.alias;
            } else if (!addresses.contains(answer.address)) {
                addresses.push_back(answer.address);
            }
        }
        if (!alias.isEmpty()) {
            if (!addresses.isEmpty()) { return std::nullopt; }
            current = alias;
        } else {
            if (addresses.size() > 16) { return std::nullopt; }
            return addresses;
        }
    }
    return std::nullopt;
}

} // namespace

bool detail::hasBoundResponseFraming(const int status,
    const QList<QPair<QByteArray, QByteArray>>& headers)
{
    unsigned lengths = 0;
    unsigned encodings = 0;
    for (const auto& [name, value] : headers) {
        if (name.compare("Content-Length", Qt::CaseInsensitive) == 0) {
            ++lengths;
            const auto length = value.trimmed();
            if (length.isEmpty() || !std::ranges::all_of(length,
                    [](const char c) { return c >= '0' && c <= '9'; })) { return false; }
        } else if (name.compare("Transfer-Encoding", Qt::CaseInsensitive) == 0) {
            ++encodings;
            if (value.trimmed().compare("chunked", Qt::CaseInsensitive) != 0) { return false; }
        }
    }
    return lengths <= 1U && encodings <= 1U && lengths + encodings <= 1U &&
        (lengths + encodings == 1U || status == 204 || status == 304);
}

class QtTunnelBoundProxy::Impl final : public QObject {
public:
    Impl(const agent::LocalAgentTunnelRoute& route, const QUrl& origin,
        const bool allowLoopback, const quint16 dnsPort,
        const bool direct = false, std::function<bool(const QHostAddress&)> validator = {},
        std::optional<std::chrono::steady_clock::time_point> absoluteDeadline = std::nullopt)
        : route_(route), host_(QHostAddress(origin.host()).isNull()
              ? QUrl::toAce(origin.host()).toLower()
              : QHostAddress(origin.host()).toString().toLatin1()),
          port_(static_cast<quint16>(origin.port(origin.scheme() == "https" ? 443 : 80))),
          allowLoopback_(allowLoopback), dnsPort_(dnsPort),
          username_(randomToken()), password_(randomToken()), direct_(direct), targetValidator_(std::move(validator)),
          deadline_(absoluteDeadline.value_or(std::chrono::steady_clock::now() + std::chrono::seconds(30)))
    {
        if (host_.isEmpty() || host_.size() > 253 || port_ == 0U ||
            (!direct_ && (route_.sourceAddresses.empty() || route_.sourceAddresses.size() > 8U ||
            route_.dnsServers.empty() || route_.dnsServers.size() > 8U ||
            !currentInterface().isValid()))) { return; }
        QHostAddress literal(QString::fromLatin1(host_));
        if ((!literal.isNull() && !usableAddress(literal, allowLoopback_)) ||
            host_ == "localhost" || host_.endsWith(".localhost")) { return; }
        listener_.setProxy(QNetworkProxy::NoProxy);
        for (auto* timer : {&dnsTimer_, &connectTimer_, &deadlineTimer_}) timer->setSingleShot(true);
        QObject::connect(&dnsTimer_, &QTimer::timeout, this, [this] { advanceDns(); });
        QObject::connect(&connectTimer_, &QTimer::timeout, this, [this] { advanceUpstream(); });
        QObject::connect(&deadlineTimer_, &QTimer::timeout, this, [this] { fail(); });
        const auto remaining = remainingMilliseconds();
        if (remaining <= 0) return;
        deadlineTimer_.start(remaining);
        listener_.setMaxPendingConnections(1);
        if (!listener_.listen(QHostAddress::LocalHost, 0)) { return; }
        QObject::connect(&listener_, &QTcpServer::newConnection, this, [this] {
            if (client_) { fail(); return; }
            client_.reset(listener_.nextPendingConnection());
            listener_.close();
            client_->setReadBufferSize(BufferLimit);
            QObject::connect(client_.get(), &QTcpSocket::readyRead, this, [this] { receiveClient(); });
            QObject::connect(client_.get(), &QTcpSocket::disconnected, this, [this] { fail(); });
            QObject::connect(client_.get(), &QTcpSocket::bytesWritten, this, [this] { relay(upstream_.get(), client_.get()); });
        });
        ready_ = true;
    }

    ~Impl() override
    {
        failed_ = true;
        for (auto* socket : {static_cast<QAbstractSocket*>(client_.get()),
                 static_cast<QAbstractSocket*>(upstream_.get()),
                 static_cast<QAbstractSocket*>(dns_.get())}) {
            if (socket) {
                QObject::disconnect(socket, nullptr, this, nullptr);
                socket->abort();
            }
        }
        username_.fill('\0');
        password_.fill('\0');
        handshake_.fill('\0');
    }

    bool ready() const noexcept { return ready_; }
    QNetworkProxy proxy() const
    {
        QNetworkProxy result(QNetworkProxy::Socks5Proxy, QStringLiteral("127.0.0.1"),
            listener_.serverPort(), QString::fromLatin1(username_), QString::fromLatin1(password_));
        result.setCapabilities(QNetworkProxy::TunnelingCapability | QNetworkProxy::HostNameLookupCapability);
        return result;
    }

private:
    QNetworkInterface currentInterface() const
    {
        unsigned index = 0;
#ifdef _WIN32
        NET_LUID luid{};
        luid.Value = route_.interfaceId;
        NET_IFINDEX nativeIndex = 0;
        if (ConvertInterfaceLuidToIndex(&luid, &nativeIndex) != NO_ERROR) { return {}; }
        index = nativeIndex;
#elif defined(__linux__) && !defined(__ANDROID__)
        if (route_.interfaceId > static_cast<std::uint64_t>((std::numeric_limits<int>::max)())) { return {}; }
        index = static_cast<unsigned>(route_.interfaceId);
#else
        return {};
#endif
        if (index == 0U || index > static_cast<unsigned>((std::numeric_limits<int>::max)())) { return {}; }
        const auto result = QNetworkInterface::interfaceFromIndex(static_cast<int>(index));
        if (!result.isValid() || !result.flags().testFlag(QNetworkInterface::IsUp) ||
            (!allowLoopback_ && result.flags().testFlag(QNetworkInterface::IsLoopBack))) { return {}; }
        return result;
    }

    bool bind(QAbstractSocket& socket, const QHostAddress& remote)
    {
        if (direct_) {
            if (!usableAddress(remote, false)) return false;
            socket.setProxy(QNetworkProxy::NoProxy);
            socket.setReadBufferSize(BufferLimit);
            return true;
        }
        const auto device = currentInterface();
        if (!device.isValid() || !usableAddress(remote, allowLoopback_)) { return false; }
        QHostAddress source;
        for (const auto& text : route_.sourceAddresses) {
            const QHostAddress address(QString::fromStdString(text));
            if (address.protocol() != remote.protocol() || !usableAddress(address, allowLoopback_)) { continue; }
            if (std::ranges::any_of(device.addressEntries(), [&](const auto& entry) { return entry.ip() == address; })) {
                source = address;
                break;
            }
        }
        if (source.isNull()) { return false; }
        socket.setProxy(QNetworkProxy::NoProxy);
        socket.setReadBufferSize(BufferLimit);
        if (!socket.bind(source, 0, QAbstractSocket::DontShareAddress)) { return false; }
#ifdef _WIN32
        const bool ipv4 = source.protocol() == QAbstractSocket::IPv4Protocol;
        const DWORD index = static_cast<DWORD>(device.index());
        const DWORD option = ipv4 ? htonl(index) : index;
        const int level = ipv4 ? IPPROTO_IP : IPPROTO_IPV6;
        const int name = ipv4 ? IP_UNICAST_IF : IPV6_UNICAST_IF;
        DWORD observed = 0;
        int size = sizeof(observed);
        if (setsockopt(static_cast<SOCKET>(socket.socketDescriptor()), level, name,
                reinterpret_cast<const char*>(&option), sizeof(option)) != 0 ||
            getsockopt(static_cast<SOCKET>(socket.socketDescriptor()), level, name,
                reinterpret_cast<char*>(&observed), &size) != 0 || observed != index) { return false; }
#elif defined(__linux__) && !defined(__ANDROID__)
        const auto name = device.name().toLocal8Bit();
        std::array<char, IF_NAMESIZE> observed{};
        socklen_t size = static_cast<socklen_t>(observed.size());
        const int descriptor = static_cast<int>(socket.socketDescriptor());
        if (setsockopt(descriptor, SOL_SOCKET, SO_BINDTODEVICE, name.constData(),
                static_cast<socklen_t>(name.size() + 1)) != 0 ||
            getsockopt(descriptor, SOL_SOCKET, SO_BINDTODEVICE, observed.data(), &size) != 0 ||
            QByteArray(observed.data()) != name) { return false; }
#else
        return false;
#endif
        // Re-read identity/address ownership after binding. No packet has been
        // sent yet; a removed/replaced adapter never becomes a direct fallback.
        const auto verified = currentInterface();
        return verified.index() == device.index() && socket.localAddress() == source &&
            std::ranges::any_of(verified.addressEntries(),
                [&](const auto& entry) { return entry.ip() == source; });
    }

    void fail()
    {
        if (failed_) { return; }
        failed_ = true;
        dnsTimer_.stop(); connectTimer_.stop(); deadlineTimer_.stop();
        listener_.close();
        if (dns_) { dns_->abort(); }
        if (upstream_) { upstream_->abort(); }
        if (client_) { client_->abort(); }
    }

    void receiveClient()
    {
        if (failed_) { return; }
        if (phase_ == 4) { relay(client_.get(), upstream_.get()); return; }
        if (phase_ == 3) { return; }
        handshake_.append(client_->read(1025 - handshake_.size()));
        if (handshake_.size() > 1024) { fail(); return; }
        for (;;) {
            if (phase_ == 0) {
                if (handshake_.size() < 2) { return; }
                const qsizetype count = static_cast<unsigned char>(handshake_[1]);
                if (handshake_[0] != 5 || count == 0) { fail(); return; }
                if (handshake_.size() < 2 + count) { return; }
                if (!handshake_.mid(2, count).contains(char{2})) { fail(); return; }
                handshake_.remove(0, 2 + count);
                client_->write(QByteArray::fromHex("0502"));
                phase_ = 1;
            } else if (phase_ == 1) {
                if (handshake_.size() < 2) { return; }
                const qsizetype userSize = static_cast<unsigned char>(handshake_[1]);
                if (handshake_[0] != 1 || userSize != username_.size()) { fail(); return; }
                if (handshake_.size() < 3 + userSize) { return; }
                const qsizetype passwordSize = static_cast<unsigned char>(handshake_[2 + userSize]);
                if (passwordSize != password_.size()) { fail(); return; }
                if (handshake_.size() < 3 + userSize + passwordSize) { return; }
                if (handshake_.mid(2, userSize) != username_ ||
                    handshake_.mid(3 + userSize, passwordSize) != password_) { fail(); return; }
                handshake_.remove(0, 3 + userSize + passwordSize);
                client_->write(QByteArray::fromHex("0100"));
                phase_ = 2;
            } else if (phase_ == 2) {
                if (handshake_.size() < 5) { return; }
                if (handshake_[0] != 5 || handshake_[1] != 1 || handshake_[2] != 0) { fail(); return; }
                qsizetype end = 0;
                QByteArray requested;
                if (handshake_[3] == 3) {
                    const qsizetype length = static_cast<unsigned char>(handshake_[4]);
                    if (length == 0) { fail(); return; }
                    end = 5 + length;
                    if (handshake_.size() < end + 2) { return; }
                    requested = handshake_.mid(5, length).toLower();
                } else if (handshake_[3] == 1) {
                    end = 8;
                    if (handshake_.size() < end + 2) { return; }
                    requested = QHostAddress((static_cast<quint32>(word(handshake_, 4)) << 16U) |
                        word(handshake_, 6)).toString().toLatin1();
                } else if (handshake_[3] == 4) {
                    end = 20;
                    if (handshake_.size() < end + 2) { return; }
                    Q_IPV6ADDR address{};
                    for (qsizetype i = 0; i < 16; ++i) { address[i] = static_cast<quint8>(handshake_[4 + i]); }
                    requested = QHostAddress(address).toString().toLatin1();
                } else { fail(); return; }
                if (requested != host_ || word(handshake_, end) != port_ || handshake_.size() != end + 2) { fail(); return; }
                handshake_.clear();
                phase_ = 3;
                const QHostAddress literal(QString::fromLatin1(host_));
                if (!literal.isNull()) { connectUpstream({literal}); }
                else if (direct_) {
                    QHostInfo::lookupHost(QString::fromLatin1(host_), this, [this](const QHostInfo& info) {
                        if (failed_) return;
                        if (info.error() != QHostInfo::NoError) { fail(); return; }
                        connectUpstream(info.addresses());
                    });
                } else {
                    resolve(hasSource(QAbstractSocket::IPv4Protocol) ? 1 : 28);
                }
                return;
            } else { return; }
        }
    }

    int remainingMilliseconds() const
    {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline_ - std::chrono::steady_clock::now()).count();
        return static_cast<int>((std::clamp)(remaining, std::chrono::milliseconds::rep{0},
            static_cast<std::chrono::milliseconds::rep>((std::numeric_limits<int>::max)())));
    }

    int attemptMilliseconds(const std::size_t remainingAttempts) const
    {
        // Reserve a share for every remaining candidate and for TLS/HTTP.
        return (std::max)(1, (std::min)(750,
            remainingMilliseconds() / static_cast<int>(remainingAttempts + 1U)));
    }

    bool hasSource(const QAbstractSocket::NetworkLayerProtocol protocol) const
    {
        return std::ranges::any_of(route_.sourceAddresses, [protocol](const auto& text) {
            return QHostAddress(QString::fromStdString(text)).protocol() == protocol;
        });
    }

    void resolve(const quint16 type)
    {
        dnsType_ = type;
        dnsIndex_ = 0U;
        startNextDns();
    }

    void finishDnsFamily()
    {
        if (dnsType_ == 1U && hasSource(QAbstractSocket::IPv6Protocol)) resolve(28);
        else connectUpstream(resolvedAddresses_);
    }

    void advanceDns()
    {
        if (failed_ || dnsAdvancing_) return;
        dnsAdvancing_ = true;
        dnsTimer_.stop();
        if (dns_) { QObject::disconnect(dns_.get(), nullptr, this, nullptr); dns_->abort(); }
        // A signal sender is destroyed only after its callback has returned.
        QMetaObject::invokeMethod(this, [this] {
            dnsAdvancing_ = false;
            if (!failed_) startNextDns();
        }, Qt::QueuedConnection);
    }

    void startNextDns()
    {
        if (failed_) return;
        if (remainingMilliseconds() <= 0) { fail(); return; }
        QHostAddress server;
        while (dnsIndex_ < route_.dnsServers.size()) {
            const QHostAddress candidate(QString::fromStdString(route_.dnsServers[dnsIndex_++]));
            dns_ = std::make_unique<QUdpSocket>();
            if (bind(*dns_, candidate)) { server = candidate; break; }
        }
        if (server.isNull()) { finishDnsFamily(); return; }
        const auto type = dnsType_;
        QByteArray query;
        appendWord(query, static_cast<quint16>(QRandomGenerator::system()->generate() & 0xffffU));
        query.append(QByteArray::fromHex("01000001000000000000"));
        for (const auto& label : host_.split('.')) {
            if (label.isEmpty() || label.size() > 63) { fail(); return; }
            query.append(static_cast<char>(label.size()));
            query.append(label);
        }
        query.append(char{0});
        appendWord(query, type);
        appendWord(query, 1);
        QObject::connect(dns_.get(), &QUdpSocket::readyRead, this, [this, query, type, server] {
            if (failed_ || dnsAdvancing_ || !dns_->hasPendingDatagrams()) { return; }
            const auto datagram = dns_->receiveDatagram(DnsLimit + 1);
            if (datagram.senderAddress() != server || datagram.senderPort() != dnsPort_) { fail(); return; }
            bool refused = false;
            const auto addresses = dnsAddresses(datagram.data(), query, host_, type, refused);
            if (!addresses) { fail(); return; }
            if (refused) { advanceDns(); return; }
            dnsTimer_.stop();
            QObject::disconnect(dns_.get(), nullptr, this, nullptr);
            dns_->close();
            for (const auto& address : *addresses)
                if (!resolvedAddresses_.contains(address)) resolvedAddresses_.push_back(address);
            QMetaObject::invokeMethod(this, [this] { if (!failed_) finishDnsFamily(); }, Qt::QueuedConnection);
        });
        QObject::connect(dns_.get(), &QUdpSocket::errorOccurred, this,
            [this](QAbstractSocket::SocketError) { advanceDns(); });
        const auto families = type == 1U && hasSource(QAbstractSocket::IPv6Protocol) ? 2U : 1U;
        dnsTimer_.start(attemptMilliseconds((route_.dnsServers.size() - dnsIndex_ + 1U) * families));
        if (dns_->writeDatagram(query, server, dnsPort_) != query.size()) advanceDns();
    }

    void connectUpstream(const QList<QHostAddress>& addresses)
    {
        if (failed_) { return; }
        if (addresses.isEmpty() || addresses.size() > 32 ||
            (targetValidator_ && std::ranges::any_of(addresses, [this](const auto& address) {
                return !targetValidator_(address);
            }))) { fail(); return; }
        // Alternate families while preserving DNS order within each family.
        QList<QHostAddress> primary, secondary;
        const auto firstProtocol = addresses.front().protocol();
        for (const auto& address : addresses) {
            auto& queue = address.protocol() == firstProtocol ? primary : secondary;
            if (!queue.contains(address)) queue.push_back(address);
        }
        for (qsizetype index = 0; index < (std::max)(primary.size(), secondary.size()); ++index) {
            if (index < primary.size()) pendingAddresses_.push_back(primary[index]);
            if (index < secondary.size()) pendingAddresses_.push_back(secondary[index]);
        }
        startNextUpstream();
    }

    void advanceUpstream()
    {
        if (failed_ || phase_ != 3 || upstreamAdvancing_) return;
        upstreamAdvancing_ = true;
        connectTimer_.stop();
        if (upstream_) { QObject::disconnect(upstream_.get(), nullptr, this, nullptr); upstream_->abort(); }
        QMetaObject::invokeMethod(this, [this] {
            upstreamAdvancing_ = false;
            if (!failed_) startNextUpstream();
        }, Qt::QueuedConnection);
    }

    void startNextUpstream()
    {
        if (failed_) return;
        if (remainingMilliseconds() <= 0) { fail(); return; }
        QHostAddress destination;
        while (!pendingAddresses_.isEmpty()) {
            const auto address = pendingAddresses_.takeFirst();
            upstream_ = std::make_unique<QTcpSocket>();
            if (bind(*upstream_, address)) { destination = address; break; }
        }
        if (destination.isNull()) { fail(); return; }
        QObject::connect(upstream_.get(), &QTcpSocket::connected, this, [this] {
            if (failed_ || upstreamAdvancing_ || remainingMilliseconds() <= 0) { fail(); return; }
            if (!direct_ && !currentInterface().isValid()) { fail(); return; }
            connectTimer_.stop(); deadlineTimer_.stop();
            client_->write(QByteArray::fromHex("05000001000000000000"));
            phase_ = 4;
            relay(client_.get(), upstream_.get());
        });
        QObject::connect(upstream_.get(), &QTcpSocket::readyRead, this, [this] { relay(upstream_.get(), client_.get()); });
        QObject::connect(upstream_.get(), &QTcpSocket::bytesWritten, this, [this] { relay(client_.get(), upstream_.get()); });
        QObject::connect(upstream_.get(), &QTcpSocket::errorOccurred, this,
            [this](const QAbstractSocket::SocketError error) {
                if (phase_ == 3) { advanceUpstream(); return; }
                // A server's Connection: close must flush the already received
                // response through the local socket, not discard its buffer.
                if (error != QAbstractSocket::RemoteHostClosedError) { fail(); }
            });
        QObject::connect(upstream_.get(), &QTcpSocket::disconnected, this, [this] {
            if (failed_) { return; }
            if (phase_ == 3) { advanceUpstream(); return; }
            upstreamClosed_ = true;
            relay(upstream_.get(), client_.get());
            // Qt 6.11's SOCKS engine discards its unread input on TCP FIN.
            // Keep the local stream alive until the HTTP owner has consumed
            // the framed response, or its deadline tears down this proxy.
            // Close-delimited responses are rejected by the HTTP boundary.
        });
        connectTimer_.start(attemptMilliseconds(static_cast<std::size_t>(pendingAddresses_.size()) + 1U));
        upstream_->connectToHost(destination, port_);
    }

    void relay(QTcpSocket* source, QTcpSocket* destination)
    {
        if (failed_ || phase_ != 4 || !source || !destination) { return; }
        if (upstreamClosed_ && source == client_.get()) { return; }
        if (!direct_ && !currentInterface().isValid()) { fail(); return; }
        while (source->bytesAvailable() > 0 && destination->bytesToWrite() < BufferLimit) {
            const QByteArray bytes = source->read((std::min)(qint64{16384}, BufferLimit - destination->bytesToWrite()));
            if (bytes.isEmpty() || destination->write(bytes) != bytes.size()) { fail(); return; }
        }
    }

    agent::LocalAgentTunnelRoute route_;
    QByteArray host_;
    quint16 port_;
    bool allowLoopback_;
    quint16 dnsPort_;
    QByteArray username_;
    QByteArray password_;
    QTcpServer listener_;
    std::unique_ptr<QTcpSocket> client_;
    std::unique_ptr<QTcpSocket> upstream_;
    std::unique_ptr<QUdpSocket> dns_;
    QByteArray handshake_;
    int phase_{0};
    bool ready_{false};
    bool failed_{false};
    bool upstreamClosed_{false};
    bool direct_{false};
    std::function<bool(const QHostAddress&)> targetValidator_;
    std::chrono::steady_clock::time_point deadline_;
    QTimer dnsTimer_, connectTimer_, deadlineTimer_;
    QList<QHostAddress> resolvedAddresses_, pendingAddresses_;
    std::size_t dnsIndex_{0U};
    quint16 dnsType_{1U};
    bool dnsAdvancing_{false}, upstreamAdvancing_{false};
};

QtTunnelBoundProxy::QtTunnelBoundProxy(const agent::LocalAgentTunnelRoute& route,
    const QUrl& origin, const bool allowLoopbackForTests, const quint16 dnsPortForTests,
    const std::optional<std::chrono::steady_clock::time_point> absoluteDeadline)
    : impl_(std::make_unique<Impl>(route, origin, allowLoopbackForTests, dnsPortForTests, false,
          std::function<bool(const QHostAddress&)>{}, absoluteDeadline))
{
}
QtTunnelBoundProxy::~QtTunnelBoundProxy() = default;
QtTunnelBoundProxy::QtTunnelBoundProxy(std::optional<agent::LocalAgentTunnelRoute> capturedRoute,
    const QUrl& origin, std::function<bool(const QHostAddress&)> targetValidator,
    const std::optional<std::chrono::steady_clock::time_point> absoluteDeadline)
    : impl_(std::make_unique<Impl>(capturedRoute.value_or(agent::LocalAgentTunnelRoute{}), origin,
          false, 53, !capturedRoute.has_value(), targetValidator ? std::move(targetValidator) :
              std::function<bool(const QHostAddress&)>{[](const QHostAddress&) { return false; }}, absoluteDeadline))
{
}
bool QtTunnelBoundProxy::ready() const noexcept { return impl_->ready(); }
QNetworkProxy QtTunnelBoundProxy::proxy() const { return impl_->proxy(); }

} // namespace devour::client
