#include "agent/linux/LinuxWireGuardNetlinkApi.h"

#if defined(__linux__)

#include "profile/StorageSupport.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/wireguard.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::size_t NetlinkAlignment = 4U;
constexpr std::size_t MaximumNetlinkMessageBytes = 64U * 1024U;
constexpr std::size_t MaximumNetlinkDatagrams = 16U;
constexpr long NetlinkTimeoutSeconds = 5L;

[[nodiscard]] constexpr std::size_t aligned(
    const std::size_t value) noexcept
{
    return (value + NetlinkAlignment - 1U) & ~(NetlinkAlignment - 1U);
}

class OwnedSocket final {
public:
    explicit OwnedSocket(const int value = -1) noexcept : value_(value) {}
    OwnedSocket(const OwnedSocket&) = delete;
    OwnedSocket& operator=(const OwnedSocket&) = delete;
    OwnedSocket(OwnedSocket&& other) noexcept
        : value_(std::exchange(other.value_, -1))
    {
    }
    ~OwnedSocket()
    {
        if (value_ >= 0) {
            close(value_);
        }
    }
    [[nodiscard]] int get() const noexcept { return value_; }
    [[nodiscard]] explicit operator bool() const noexcept
    {
        return value_ >= 0;
    }

private:
    int value_;
};

class NetlinkMessage final {
public:
    template <typename Payload>
    NetlinkMessage(
        const std::uint16_t type,
        const std::uint16_t flags,
        const std::uint32_t sequence,
        const Payload& payload)
        : bytes_(aligned(sizeof(nlmsghdr) + sizeof(Payload)), 0U)
    {
        auto* header = reinterpret_cast<nlmsghdr*>(bytes_.data());
        header->nlmsg_len = static_cast<std::uint32_t>(
            sizeof(nlmsghdr) + sizeof(Payload));
        header->nlmsg_type = type;
        header->nlmsg_flags = flags;
        header->nlmsg_seq = sequence;
        header->nlmsg_pid = 0U;
        std::memcpy(
            bytes_.data() + sizeof(nlmsghdr), &payload, sizeof(payload));
    }

    [[nodiscard]] bool append(
        const std::uint16_t type,
        const std::span<const std::uint8_t> payload)
    {
        if (payload.size() >
                (std::numeric_limits<std::uint16_t>::max)() -
                    sizeof(nlattr) ||
            bytes_.size() > MaximumNetlinkMessageBytes) {
            return false;
        }
        const std::size_t start = aligned(header()->nlmsg_len);
        const std::size_t attributeLength = sizeof(nlattr) + payload.size();
        const std::size_t end = start + aligned(attributeLength);
        if (end > MaximumNetlinkMessageBytes) {
            return false;
        }
        bytes_.resize(end, 0U);
        auto* attribute = reinterpret_cast<nlattr*>(bytes_.data() + start);
        attribute->nla_len = static_cast<std::uint16_t>(attributeLength);
        attribute->nla_type = type;
        if (!payload.empty()) {
            std::memcpy(
                bytes_.data() + start + sizeof(nlattr),
                payload.data(),
                payload.size());
        }
        header()->nlmsg_len = static_cast<std::uint32_t>(end);
        return true;
    }

    template <typename Value>
    [[nodiscard]] bool appendValue(
        const std::uint16_t type,
        const Value& value)
    {
        return append(
            type,
            std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(&value),
                sizeof(value)));
    }

    [[nodiscard]] bool appendString(
        const std::uint16_t type,
        const std::string_view value)
    {
        if (value.empty() || value.find('\0') != std::string_view::npos) {
            return false;
        }
        std::vector<std::uint8_t> terminated(
            value.begin(), value.end());
        terminated.push_back(0U);
        return append(
            type,
            std::span<const std::uint8_t>(terminated));
    }

    [[nodiscard]] std::optional<std::size_t> beginNested(
        const std::uint16_t type)
    {
        const std::size_t start = aligned(header()->nlmsg_len);
        if (!append(static_cast<std::uint16_t>(type | NLA_F_NESTED), {})) {
            return std::nullopt;
        }
        return start;
    }

    [[nodiscard]] bool endNested(const std::size_t start) noexcept
    {
        if (start + sizeof(nlattr) > header()->nlmsg_len ||
            header()->nlmsg_len - start >
                (std::numeric_limits<std::uint16_t>::max)()) {
            return false;
        }
        auto* attribute = reinterpret_cast<nlattr*>(bytes_.data() + start);
        attribute->nla_len = static_cast<std::uint16_t>(
            header()->nlmsg_len - start);
        return true;
    }

    [[nodiscard]] std::span<const std::uint8_t> bytes() const noexcept
    {
        return std::span<const std::uint8_t>(
            bytes_.data(), header()->nlmsg_len);
    }

    void wipe() noexcept
    {
        profile::secureWipe(bytes_);
    }

private:
    [[nodiscard]] nlmsghdr* header() noexcept
    {
        return reinterpret_cast<nlmsghdr*>(bytes_.data());
    }
    [[nodiscard]] const nlmsghdr* header() const noexcept
    {
        return reinterpret_cast<const nlmsghdr*>(bytes_.data());
    }

    std::vector<std::uint8_t> bytes_;
};

struct NetlinkResponse {
    std::vector<std::vector<std::uint8_t>> messages;
};

[[nodiscard]] std::uint32_t nextSequence() noexcept
{
    static std::atomic<std::uint32_t> sequence{1U};
    std::uint32_t value = sequence.fetch_add(1U, std::memory_order_relaxed);
    if (value == 0U) {
        value = sequence.fetch_add(1U, std::memory_order_relaxed);
    }
    return value;
}

[[nodiscard]] std::optional<NetlinkResponse> transact(
    const int protocol,
    const std::span<const std::uint8_t> request,
    const std::uint32_t sequence,
    const bool requirePayload)
{
    OwnedSocket socket(::socket(
        AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol));
    if (!socket) {
        std::fprintf(
            stderr,
            "Devour Linux WireGuard netlink socket failed: protocol=%d "
            "error=%d\n",
            protocol,
            errno);
        return std::nullopt;
    }
    const timeval timeout{
        .tv_sec = NetlinkTimeoutSeconds,
        .tv_usec = 0,
    };
    if (setsockopt(
            socket.get(), SOL_SOCKET, SO_RCVTIMEO,
            &timeout, sizeof(timeout)) != 0 ||
        setsockopt(
            socket.get(), SOL_SOCKET, SO_SNDTIMEO,
            &timeout, sizeof(timeout)) != 0) {
        std::fprintf(
            stderr,
            "Devour Linux WireGuard netlink timeout setup failed: "
            "protocol=%d error=%d\n",
            protocol,
            errno);
        return std::nullopt;
    }
    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    if (bind(
            socket.get(),
            reinterpret_cast<const sockaddr*>(&local),
            sizeof(local)) != 0) {
        std::fprintf(
            stderr,
            "Devour Linux WireGuard netlink bind failed: protocol=%d "
            "error=%d\n",
            protocol,
            errno);
        return std::nullopt;
    }
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    const ssize_t sent = sendto(
        socket.get(),
        request.data(),
        request.size(),
        0,
        reinterpret_cast<const sockaddr*>(&kernel),
        sizeof(kernel));
    if (sent < 0 || static_cast<std::size_t>(sent) != request.size()) {
        std::fprintf(
            stderr,
            "Devour Linux WireGuard netlink send failed: protocol=%d "
            "error=%d\n",
            protocol,
            errno);
        return std::nullopt;
    }

    NetlinkResponse response;
    bool acknowledged = false;
    std::array<std::uint8_t, MaximumNetlinkMessageBytes> buffer{};
    for (std::size_t datagram = 0U;
         datagram < MaximumNetlinkDatagrams;
         ++datagram) {
        sockaddr_nl sender{};
        socklen_t senderLength = sizeof(sender);
        const ssize_t received = recvfrom(
            socket.get(),
            buffer.data(),
            buffer.size(),
            0,
            reinterpret_cast<sockaddr*>(&sender),
            &senderLength);
        if (received <= 0 || sender.nl_pid != 0U) {
            std::fprintf(
                stderr,
                "Devour Linux WireGuard netlink receive failed: "
                "protocol=%d received=%zd sender=%u error=%d\n",
                protocol,
                received,
                sender.nl_pid,
                errno);
            return std::nullopt;
        }
        std::size_t remaining = static_cast<std::size_t>(received);
        for (auto* header = reinterpret_cast<const nlmsghdr*>(buffer.data());
             NLMSG_OK(header, remaining);
             header = NLMSG_NEXT(header, remaining)) {
            if (header->nlmsg_seq != sequence) {
                std::fprintf(
                    stderr,
                    "Devour Linux WireGuard netlink response ignored: "
                    "expected_sequence=%u actual_sequence=%u\n",
                    sequence,
                    header->nlmsg_seq);
                continue;
            }
            if (header->nlmsg_type == NLMSG_ERROR) {
                if (header->nlmsg_len < NLMSG_LENGTH(sizeof(nlmsgerr))) {
                    return std::nullopt;
                }
                const auto* error = reinterpret_cast<const nlmsgerr*>(
                    NLMSG_DATA(header));
                if (error->error != 0) {
                    std::fprintf(
                        stderr,
                        "Devour Linux WireGuard netlink request failed: "
                        "protocol=%d error=%d\n",
                        protocol,
                        -error->error);
                    return std::nullopt;
                }
                acknowledged = true;
                continue;
            }
            if (header->nlmsg_type == NLMSG_DONE) {
                return !requirePayload || !response.messages.empty()
                    ? std::optional<NetlinkResponse>(std::move(response))
                    : std::nullopt;
            }
            response.messages.emplace_back(
                reinterpret_cast<const std::uint8_t*>(header),
                reinterpret_cast<const std::uint8_t*>(header) +
                    header->nlmsg_len);
        }
        if (acknowledged &&
            (!requirePayload || !response.messages.empty())) {
            return response;
        }
    }
    return std::nullopt;
}

template <typename Callback>
[[nodiscard]] bool forEachAttribute(
    const std::span<const std::uint8_t> payload,
    Callback callback)
{
    std::size_t offset = 0U;
    while (offset < payload.size()) {
        if (payload.size() - offset < sizeof(nlattr)) {
            return false;
        }
        const auto* attribute = reinterpret_cast<const nlattr*>(
            payload.data() + offset);
        if (attribute->nla_len < sizeof(nlattr) ||
            attribute->nla_len > payload.size() - offset) {
            return false;
        }
        const auto value = payload.subspan(
            offset + sizeof(nlattr),
            attribute->nla_len - sizeof(nlattr));
        if (!callback(
                static_cast<std::uint16_t>(
                    attribute->nla_type & NLA_TYPE_MASK),
                value)) {
            return false;
        }
        offset += aligned(attribute->nla_len);
        if (offset > payload.size()) {
            return false;
        }
    }
    return true;
}

template <typename Value>
[[nodiscard]] bool readValue(
    const std::span<const std::uint8_t> bytes,
    Value& value) noexcept
{
    if (bytes.size() != sizeof(Value)) {
        return false;
    }
    std::memcpy(&value, bytes.data(), sizeof(Value));
    return true;
}

[[nodiscard]] bool readString(
    const std::span<const std::uint8_t> bytes,
    std::string& value)
{
    if (bytes.size() < 2U || bytes.back() != 0U ||
        std::find(bytes.begin(), bytes.end() - 1, 0U) != bytes.end() - 1) {
        return false;
    }
    value.assign(
        reinterpret_cast<const char*>(bytes.data()), bytes.size() - 1U);
    return true;
}

[[nodiscard]] std::optional<std::uint16_t> resolveWireGuardFamily()
{
    const std::uint32_t sequence = nextSequence();
    const genlmsghdr generic{
        .cmd = CTRL_CMD_GETFAMILY,
        .version = 1U,
        .reserved = 0U,
    };
    NetlinkMessage message(
        GENL_ID_CTRL,
        NLM_F_REQUEST | NLM_F_ACK,
        sequence,
        generic);
    if (!message.appendString(CTRL_ATTR_FAMILY_NAME, WG_GENL_NAME)) {
        return std::nullopt;
    }
    const auto response = transact(
        NETLINK_GENERIC, message.bytes(), sequence, true);
    if (!response.has_value()) {
        return std::nullopt;
    }
    std::optional<std::uint16_t> family;
    for (const auto& bytes : response->messages) {
        if (bytes.size() < NLMSG_LENGTH(sizeof(genlmsghdr))) {
            return std::nullopt;
        }
        const auto* header = reinterpret_cast<const nlmsghdr*>(bytes.data());
        const auto payload = std::span<const std::uint8_t>(
            bytes.data() + NLMSG_LENGTH(sizeof(genlmsghdr)),
            header->nlmsg_len - NLMSG_LENGTH(sizeof(genlmsghdr)));
        if (!forEachAttribute(payload, [&](const std::uint16_t type,
                                           const auto value) {
                if (type != CTRL_ATTR_FAMILY_ID) {
                    return true;
                }
                std::uint16_t id = 0U;
                if (!readValue(value, id) || id < NLMSG_MIN_TYPE) {
                    return false;
                }
                family = id;
                return true;
            })) {
            return std::nullopt;
        }
    }
    return family;
}

[[nodiscard]] bool appendEndpoint(
    NetlinkMessage& message,
    const WireGuardEndpoint& endpoint)
{
    if (endpoint.address.family == WireGuardAddressFamily::Ipv4) {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(endpoint.port);
        std::memcpy(
            &address.sin_addr,
            endpoint.address.bytes.data(),
            sizeof(address.sin_addr));
        return message.appendValue(WGPEER_A_ENDPOINT, address);
    }
    if (endpoint.address.family == WireGuardAddressFamily::Ipv6) {
        sockaddr_in6 address{};
        address.sin6_family = AF_INET6;
        address.sin6_port = htons(endpoint.port);
        std::memcpy(
            &address.sin6_addr,
            endpoint.address.bytes.data(),
            sizeof(address.sin6_addr));
        return message.appendValue(WGPEER_A_ENDPOINT, address);
    }
    return false;
}

[[nodiscard]] bool appendAllowedIp(
    NetlinkMessage& message,
    const WireGuardIpPrefix& prefix)
{
    const auto nested = message.beginNested(0U);
    const std::uint16_t family = prefix.address.family ==
            WireGuardAddressFamily::Ipv4
        ? AF_INET
        : AF_INET6;
    const std::size_t addressBytes = prefix.address.family ==
            WireGuardAddressFamily::Ipv4
        ? 4U
        : 16U;
    return nested.has_value() &&
        message.appendValue(WGALLOWEDIP_A_FAMILY, family) &&
        message.append(
            WGALLOWEDIP_A_IPADDR,
            std::span<const std::uint8_t>(
                prefix.address.bytes.data(), addressBytes)) &&
        message.appendValue(WGALLOWEDIP_A_CIDR_MASK, prefix.prefixLength) &&
        message.endNested(*nested);
}

[[nodiscard]] bool parseEndpoint(
    const std::span<const std::uint8_t> bytes,
    WireGuardEndpoint& endpoint) noexcept
{
    if (bytes.size() == sizeof(sockaddr_in)) {
        sockaddr_in address{};
        std::memcpy(&address, bytes.data(), sizeof(address));
        if (address.sin_family != AF_INET || address.sin_port == 0U) {
            return false;
        }
        endpoint.address.family = WireGuardAddressFamily::Ipv4;
        std::memcpy(
            endpoint.address.bytes.data(),
            &address.sin_addr,
            sizeof(address.sin_addr));
        endpoint.port = ntohs(address.sin_port);
        return true;
    }
    if (bytes.size() == sizeof(sockaddr_in6)) {
        sockaddr_in6 address{};
        std::memcpy(&address, bytes.data(), sizeof(address));
        if (address.sin6_family != AF_INET6 || address.sin6_port == 0U) {
            return false;
        }
        endpoint.address.family = WireGuardAddressFamily::Ipv6;
        std::memcpy(
            endpoint.address.bytes.data(),
            &address.sin6_addr,
            sizeof(address.sin6_addr));
        endpoint.port = ntohs(address.sin6_port);
        return true;
    }
    return false;
}

[[nodiscard]] bool parseAllowedIp(
    const std::span<const std::uint8_t> bytes,
    WireGuardIpPrefix& prefix)
{
    std::uint16_t family = 0U;
    std::array<std::uint8_t, 16U> address{};
    std::size_t addressSize = 0U;
    bool haveFamily = false;
    bool haveAddress = false;
    bool haveCidr = false;
    const bool parsed = forEachAttribute(
        bytes,
        [&](const std::uint16_t type, const auto value) {
        switch (type) {
        case WGALLOWEDIP_A_FAMILY:
            if (haveFamily) {
                return false;
            }
            haveFamily = readValue(value, family) &&
                (family == AF_INET || family == AF_INET6);
            return haveFamily;
        case WGALLOWEDIP_A_IPADDR: {
            if (haveAddress ||
                (value.size() != 4U && value.size() != 16U)) {
                return false;
            }
            std::copy(value.begin(), value.end(), address.begin());
            addressSize = value.size();
            haveAddress = true;
            return true;
        }
        case WGALLOWEDIP_A_CIDR_MASK:
            if (haveCidr) {
                return false;
            }
            haveCidr = readValue(value, prefix.prefixLength);
            return haveCidr;
        default:
            return true;
        }
    });
    const std::size_t expected = family == AF_INET ? 4U : 16U;
    if (!parsed || !haveFamily || !haveAddress || !haveCidr ||
        addressSize != expected ||
        prefix.prefixLength > (family == AF_INET ? 32U : 128U)) {
        return false;
    }
    prefix.address.family = family == AF_INET
        ? WireGuardAddressFamily::Ipv4
        : WireGuardAddressFamily::Ipv6;
    std::copy_n(address.begin(), addressSize, prefix.address.bytes.begin());
    return true;
}

[[nodiscard]] bool parseAllowedIps(
    const std::span<const std::uint8_t> bytes,
    std::vector<WireGuardIpPrefix>& prefixes)
{
    return forEachAttribute(bytes, [&](const std::uint16_t,
                                       const auto value) {
        WireGuardIpPrefix prefix;
        if (!parseAllowedIp(value, prefix) ||
            prefixes.size() >= MaximumWireGuardAllowedNetworks) {
            return false;
        }
        prefixes.push_back(prefix);
        return true;
    });
}

[[nodiscard]] bool parsePeer(
    const std::span<const std::uint8_t> bytes,
    LinuxWireGuardDeviceSnapshot& snapshot,
    bool& peerSeen)
{
    bool publicKeySeen = false;
    const bool parsed = forEachAttribute(
        bytes,
        [&](const std::uint16_t type, const auto value) {
        switch (type) {
        case WGPEER_A_PUBLIC_KEY: {
            std::array<std::uint8_t, WireGuardKeyBytes> publicKey{};
            if (publicKeySeen || !readValue(value, publicKey) ||
                (peerSeen && publicKey != snapshot.peerPublicKey)) {
                return false;
            }
            snapshot.peerPublicKey = publicKey;
            publicKeySeen = true;
            return true;
        }
        case WGPEER_A_ENDPOINT:
            return parseEndpoint(value, snapshot.endpoint);
        case WGPEER_A_LAST_HANDSHAKE_TIME: {
            struct KernelTimespec {
                std::int64_t seconds;
                std::int64_t nanoseconds;
            } timestamp{};
            if (!readValue(value, timestamp) || timestamp.seconds < 0 ||
                timestamp.nanoseconds < 0 ||
                timestamp.nanoseconds >= 1000000000LL) {
                return false;
            }
            snapshot.latestHandshakeUnixSeconds = timestamp.seconds;
            return true;
        }
        case WGPEER_A_RX_BYTES:
            return readValue(value, snapshot.receiveBytes);
        case WGPEER_A_TX_BYTES:
            return readValue(value, snapshot.transmitBytes);
        case WGPEER_A_ALLOWEDIPS:
            return parseAllowedIps(value, snapshot.allowedNetworks);
        case WGPEER_A_PRESHARED_KEY:
            return true;
        default:
            return true;
        }
    });
    if (!parsed || (!peerSeen && !publicKeySeen)) {
        return false;
    }
    peerSeen = true;
    return true;
}

[[nodiscard]] bool parsePeers(
    const std::span<const std::uint8_t> bytes,
    LinuxWireGuardDeviceSnapshot& snapshot,
    bool& peerSeen)
{
    std::size_t peerCount = 0U;
    return forEachAttribute(bytes, [&](const std::uint16_t,
                                       const auto value) {
        ++peerCount;
        return peerCount == 1U && parsePeer(value, snapshot, peerSeen);
    });
}

[[nodiscard]] bool parseDevice(
    const std::vector<std::uint8_t>& bytes,
    LinuxWireGuardDeviceSnapshot& snapshot,
    bool& peerSeen)
{
    if (bytes.size() < NLMSG_LENGTH(sizeof(genlmsghdr))) {
        return false;
    }
    const auto* header = reinterpret_cast<const nlmsghdr*>(bytes.data());
    const auto payload = std::span<const std::uint8_t>(
        bytes.data() + NLMSG_LENGTH(sizeof(genlmsghdr)),
        header->nlmsg_len - NLMSG_LENGTH(sizeof(genlmsghdr)));
    return forEachAttribute(payload, [&](const std::uint16_t type,
                                         const auto value) {
        switch (type) {
        case WGDEVICE_A_IFNAME:
            return readString(value, snapshot.interfaceName);
        case WGDEVICE_A_LISTEN_PORT:
            return readValue(value, snapshot.listenPort);
        case WGDEVICE_A_FWMARK:
            return readValue(value, snapshot.firewallMark);
        case WGDEVICE_A_PEERS:
            return parsePeers(value, snapshot, peerSeen);
        case WGDEVICE_A_PRIVATE_KEY:
            return true;
        default:
            return true;
        }
    });
}

class LinuxWireGuardNetlinkApi final : public ILinuxWireGuardNetlinkApi {
public:
    [[nodiscard]] bool createInterface(
        const std::string& interfaceName) override
    {
        const bool canonical =
            isCanonicalLinuxWireGuardInterfaceName(interfaceName);
        const unsigned int existing =
            canonical ? if_nametoindex(interfaceName.c_str()) : 0U;
        if (!canonical || existing != 0U) {
            std::fprintf(
                stderr,
                "Devour Linux WireGuard interface creation rejected: "
                "canonical=%d existing=%u\n",
                canonical ? 1 : 0,
                existing);
            return false;
        }
        const std::uint32_t sequence = nextSequence();
        ifinfomsg link{};
        link.ifi_family = AF_UNSPEC;
        NetlinkMessage message(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            sequence,
            link);
        if (!message.appendString(IFLA_IFNAME, interfaceName)) {
            std::fprintf(
                stderr,
                "Devour Linux WireGuard interface name packing failed\n");
            return false;
        }
        const auto linkInfo = message.beginNested(IFLA_LINKINFO);
        if (!linkInfo.has_value() ||
            !message.appendString(IFLA_INFO_KIND, WG_GENL_NAME) ||
            !message.endNested(*linkInfo)) {
            std::fprintf(
                stderr,
                "Devour Linux WireGuard link-info packing failed\n");
            return false;
        }
        const bool created = transact(
            NETLINK_ROUTE, message.bytes(), sequence, false).has_value();
        if (!created) {
            std::fprintf(
                stderr,
                "Devour Linux WireGuard interface creation transaction "
                "failed\n");
        }
        return created;
    }

    [[nodiscard]] bool applyConfiguration(
        const std::string& interfaceName,
        const std::uint32_t firewallMark,
        const WireGuardConfiguration& configuration) override
    {
        const auto family = resolveWireGuardFamily();
        if (!family.has_value() ||
            !isCanonicalLinuxWireGuardInterfaceName(interfaceName) ||
            firewallMark == 0U ||
            configuration.interfaceConfiguration.privateKey.size() !=
                WireGuardKeyBytes ||
            (configuration.peer.presharedKey.has_value() &&
             configuration.peer.presharedKey->size() != WireGuardKeyBytes)) {
            return false;
        }
        const std::uint32_t sequence = nextSequence();
        const genlmsghdr generic{
            .cmd = WG_CMD_SET_DEVICE,
            .version = WG_GENL_VERSION,
            .reserved = 0U,
        };
        NetlinkMessage message(
            *family,
            NLM_F_REQUEST | NLM_F_ACK,
            sequence,
            generic);
        const std::uint32_t deviceFlags = WGDEVICE_F_REPLACE_PEERS;
        std::uint32_t peerFlags = WGPEER_F_REPLACE_ALLOWEDIPS;
        bool complete =
            message.appendString(WGDEVICE_A_IFNAME, interfaceName) &&
            message.append(
                WGDEVICE_A_PRIVATE_KEY,
                configuration.interfaceConfiguration.privateKey.bytes()) &&
            message.appendValue(
                WGDEVICE_A_LISTEN_PORT,
                configuration.interfaceConfiguration.listenPort) &&
            message.appendValue(WGDEVICE_A_FWMARK, firewallMark) &&
            message.appendValue(WGDEVICE_A_FLAGS, deviceFlags);
        const auto peers = complete
            ? message.beginNested(WGDEVICE_A_PEERS)
            : std::nullopt;
        const auto peer = peers.has_value()
            ? message.beginNested(0U)
            : std::nullopt;
        complete = complete && peers.has_value() && peer.has_value() &&
            message.appendValue(
                WGPEER_A_PUBLIC_KEY, configuration.peer.publicKey);
        if (complete && configuration.peer.presharedKey.has_value()) {
            complete = message.append(
                WGPEER_A_PRESHARED_KEY,
                configuration.peer.presharedKey->bytes());
        }
        complete = complete &&
            appendEndpoint(message, configuration.peer.endpoint) &&
            message.appendValue(
                WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
                configuration.peer.persistentKeepaliveSeconds) &&
            message.appendValue(WGPEER_A_FLAGS, peerFlags);
        const auto allowed = complete
            ? message.beginNested(WGPEER_A_ALLOWEDIPS)
            : std::nullopt;
        if (!allowed.has_value()) {
            complete = false;
        }
        for (const auto& prefix : configuration.peer.allowedNetworks) {
            complete = complete && appendAllowedIp(message, prefix);
        }
        complete = complete && message.endNested(*allowed) &&
            message.endNested(*peer) && message.endNested(*peers);
        const auto response = complete
            ? transact(
                  NETLINK_GENERIC,
                  message.bytes(),
                  sequence,
                  false)
            : std::nullopt;
        message.wipe();
        return response.has_value();
    }

    [[nodiscard]] std::optional<LinuxWireGuardDeviceSnapshot> observe(
        const std::string& interfaceName) override
    {
        const auto family = resolveWireGuardFamily();
        if (!family.has_value() ||
            !isCanonicalLinuxWireGuardInterfaceName(interfaceName)) {
            return std::nullopt;
        }
        const std::uint32_t sequence = nextSequence();
        const genlmsghdr generic{
            .cmd = WG_CMD_GET_DEVICE,
            .version = WG_GENL_VERSION,
            .reserved = 0U,
        };
        NetlinkMessage message(
            *family,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_DUMP,
            sequence,
            generic);
        if (!message.appendString(WGDEVICE_A_IFNAME, interfaceName)) {
            return std::nullopt;
        }
        const auto response = transact(
            NETLINK_GENERIC, message.bytes(), sequence, true);
        if (!response.has_value()) {
            return std::nullopt;
        }
        LinuxWireGuardDeviceSnapshot snapshot;
        bool peerSeen = false;
        for (const auto& part : response->messages) {
            if (!parseDevice(part, snapshot, peerSeen)) {
                return std::nullopt;
            }
        }
        if (snapshot.interfaceName != interfaceName || !peerSeen) {
            return std::nullopt;
        }
        return snapshot;
    }

    [[nodiscard]] bool clearConfiguration(
        const std::string& interfaceName) override
    {
        if (!isCanonicalLinuxWireGuardInterfaceName(interfaceName)) {
            return false;
        }
        // Recovery is idempotent: the kernel may already have removed the
        // interface while the authenticated journal still needs clearing.
        if (if_nametoindex(interfaceName.c_str()) == 0U) {
            return true;
        }
        const auto family = resolveWireGuardFamily();
        if (!family.has_value()) {
            return false;
        }
        const std::uint32_t sequence = nextSequence();
        const genlmsghdr generic{
            .cmd = WG_CMD_SET_DEVICE,
            .version = WG_GENL_VERSION,
            .reserved = 0U,
        };
        NetlinkMessage message(
            *family, NLM_F_REQUEST | NLM_F_ACK, sequence, generic);
        const std::array<std::uint8_t, WireGuardKeyBytes> zeroKey{};
        const std::uint32_t flags = WGDEVICE_F_REPLACE_PEERS;
        const bool complete =
            message.appendString(WGDEVICE_A_IFNAME, interfaceName) &&
            message.appendValue(WGDEVICE_A_PRIVATE_KEY, zeroKey) &&
            message.appendValue(WGDEVICE_A_FLAGS, flags);
        const auto response = complete
            ? transact(
                  NETLINK_GENERIC,
                  message.bytes(),
                  sequence,
                  false)
            : std::nullopt;
        message.wipe();
        return response.has_value();
    }

    [[nodiscard]] bool removeInterface(
        const std::string& interfaceName) override
    {
        if (!isCanonicalLinuxWireGuardInterfaceName(interfaceName)) {
            return false;
        }
        const unsigned int index = if_nametoindex(interfaceName.c_str());
        if (index == 0U) {
            return true;
        }
        if (index > static_cast<unsigned int>(
                        (std::numeric_limits<int>::max)())) {
            return false;
        }
        const std::uint32_t sequence = nextSequence();
        ifinfomsg link{};
        link.ifi_family = AF_UNSPEC;
        link.ifi_index = static_cast<int>(index);
        NetlinkMessage message(
            RTM_DELLINK,
            NLM_F_REQUEST | NLM_F_ACK,
            sequence,
            link);
        return transact(
            NETLINK_ROUTE, message.bytes(), sequence, false).has_value();
    }
};

} // namespace

std::shared_ptr<ILinuxWireGuardNetlinkApi>
makeLinuxWireGuardNetlinkApi()
{
    return std::make_shared<LinuxWireGuardNetlinkApi>();
}

} // namespace devour::agent

#endif
