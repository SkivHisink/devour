#include "agent/linux/LinuxWireGuardNetlinkApi.h"

#if defined(__linux__)

#include "agent/linux/LinuxNetworkOwnershipFile.h"
#include "agent/linux/LinuxTunnelInterfaceApi.h"
#include "profile/StorageSupport.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/wireguard.h>
#include <net/if.h>
#include <openssl/evp.h>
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
using NetlinkClock = std::chrono::steady_clock;
constexpr auto NetlinkTimeout = std::chrono::seconds(5);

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

    NetlinkResponse() = default;
    NetlinkResponse(NetlinkResponse&&) = default;
    ~NetlinkResponse()
    {
        // WireGuard GET_DEVICE replies include private and preshared keys.
        for (auto& message : messages) OPENSSL_cleanse(message.data(), message.size());
    }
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
    const bool requirePayload,
    const NetlinkClock::time_point deadline = NetlinkClock::now() + NetlinkTimeout)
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
    const auto setTimeout = [&](const int option) {
        const auto remaining = std::chrono::ceil<std::chrono::microseconds>(deadline - NetlinkClock::now());
        if (remaining.count() <= 0) return false;
        const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(remaining);
        const timeval timeout{.tv_sec = seconds.count(), .tv_usec = (remaining - seconds).count()};
        return setsockopt(socket.get(), SOL_SOCKET, option, &timeout, sizeof(timeout)) == 0;
    };
    if (!setTimeout(SO_SNDTIMEO)) {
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
    const auto flags = reinterpret_cast<const nlmsghdr*>(request.data())->nlmsg_flags;
    const bool dump = requirePayload && (flags & NLM_F_DUMP) == NLM_F_DUMP;
    struct ReplyBuffer {
        alignas(nlmsghdr) std::array<std::uint8_t, MaximumNetlinkMessageBytes> bytes{};
        ~ReplyBuffer() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
    } buffer;
    for (std::size_t datagram = 0U;
         datagram < MaximumNetlinkDatagrams;
         ++datagram) {
        if (!setTimeout(SO_RCVTIMEO)) return std::nullopt;
        sockaddr_nl sender{};
        socklen_t senderLength = sizeof(sender);
        const ssize_t received = recvfrom(
            socket.get(),
            buffer.bytes.data(),
            buffer.bytes.size(),
            MSG_TRUNC,
            reinterpret_cast<sockaddr*>(&sender),
            &senderLength);
        if (received <= 0 || static_cast<std::size_t>(received) > buffer.bytes.size() || sender.nl_pid != 0U) {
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
        for (auto* header = reinterpret_cast<const nlmsghdr*>(buffer.bytes.data());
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
            if ((header->nlmsg_flags & NLM_F_DUMP_INTR) != 0) return std::nullopt;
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
                if (header->nlmsg_len < NLMSG_LENGTH(sizeof(int))) return std::nullopt;
                int error{};
                std::memcpy(&error, NLMSG_DATA(header), sizeof(error));
                if (error != 0) return std::nullopt;
                return !requirePayload || !response.messages.empty()
                    ? std::optional<NetlinkResponse>(std::move(response))
                    : std::nullopt;
            }
            response.messages.emplace_back(
                reinterpret_cast<const std::uint8_t*>(header),
                reinterpret_cast<const std::uint8_t*>(header) +
                    header->nlmsg_len);
        }
        if (!dump && acknowledged &&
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

[[nodiscard]] std::optional<std::uint16_t> resolveWireGuardFamily(
    const NetlinkClock::time_point deadline = NetlinkClock::now() + NetlinkTimeout)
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
        NETLINK_GENERIC, message.bytes(), sequence, true, deadline);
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

using PublicKey = std::array<std::uint8_t, WireGuardKeyBytes>;

[[nodiscard]] std::string keyHex(const PublicKey& key)
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    for (const auto byte : key) {
        result += digits[byte >> 4U];
        result += digits[byte & 15U];
    }
    return result;
}

[[nodiscard]] std::string wireGuardReceiptPrefix(const LinuxOwnedLink& link)
{
    return linux_ownership_detail::receiptNameForLink("wg-config", link.alias) + '-';
}

[[nodiscard]] std::optional<PublicKey> devicePublicKey(const WireGuardConfiguration& configuration)
{
    const auto bytes = configuration.interfaceConfiguration.privateKey.bytes();
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, bytes.data(), bytes.size()), &EVP_PKEY_free);
    PublicKey result{};
    auto size = result.size();
    if (!key || EVP_PKEY_get_raw_public_key(key.get(), result.data(), &size) != 1 || size != result.size())
        return std::nullopt;
    return result;
}

struct DeviceKeys {
    std::optional<PublicKey> device;
    std::vector<PublicKey> peers;
};

[[nodiscard]] std::optional<DeviceKeys> readDeviceKeys(const std::uint16_t family, const LinuxOwnedLink& link,
    const NetlinkClock::time_point deadline = NetlinkClock::now() + NetlinkTimeout)
{
    const auto sequence = nextSequence();
    NetlinkMessage request(family, NLM_F_REQUEST | NLM_F_ACK | NLM_F_DUMP, sequence,
        genlmsghdr{.cmd = WG_CMD_GET_DEVICE, .version = WG_GENL_VERSION});
    if (!request.appendValue(WGDEVICE_A_IFINDEX, link.index)) return std::nullopt;
    const auto response = transact(NETLINK_GENERIC, request.bytes(), sequence, true, deadline);
    if (!response) return std::nullopt;
    DeviceKeys keys;
    bool seenIndex = false;
    bool complete = !response->messages.empty();
    for (const auto& message : response->messages) {
        const auto offset = NLMSG_HDRLEN + GENL_HDRLEN;
        complete = complete && message.size() >= offset &&
            forEachAttribute(std::span(message).subspan(offset), [&](auto type, auto bytes) {
                if (type == WGDEVICE_A_IFINDEX) {
                    std::uint32_t index{};
                    seenIndex = readValue(bytes, index) && index == link.index;
                    return seenIndex;
                }
                if (type == WGDEVICE_A_PUBLIC_KEY) {
                    keys.device.emplace();
                    return readValue(bytes, *keys.device);
                }
                if (type != WGDEVICE_A_PEERS) return true;
                return forEachAttribute(bytes, [&](auto, auto peer) {
                    std::optional<PublicKey> key;
                    const auto valid = forEachAttribute(peer, [&](auto field, auto value) {
                        if (field != WGPEER_A_PUBLIC_KEY) return true;
                        key.emplace();
                        return readValue(value, *key);
                    });
                    if (!valid || !key) return false;
                    if (std::ranges::find(keys.peers, *key) == keys.peers.end()) keys.peers.push_back(*key);
                    return true;
                });
            });
    }
    if (!complete || !seenIndex) return std::nullopt;
    return keys;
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
        const auto alias = recordLinuxTunnelLinkIntent(interfaceName);
        if (!alias || !message.appendString(IFLA_IFNAME, interfaceName) ||
            !message.appendValue(IFLA_GROUP, linuxWireGuardCreationGroup(*alias))) {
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
        // RTM_NEWLINK creation applies the group but does not set the alias.
        return created && publishLinuxWireGuardLinkAlias(interfaceName, *alias);
    }

    [[nodiscard]] bool applyConfiguration(
        const std::string& interfaceName,
        const std::uint32_t firewallMark,
        const WireGuardConfiguration& configuration) override
    {
        const auto family = resolveWireGuardFamily();
        const auto owned = findLinuxOwnedTunnelLink(interfaceName);
        if (!family.has_value() || !owned || owned->kind != WG_GENL_NAME ||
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
        std::uint32_t peerFlags = WGPEER_F_REPLACE_ALLOWEDIPS;
        bool complete =
            message.appendValue(WGDEVICE_A_IFINDEX, owned->index) &&
            message.append(
                WGDEVICE_A_PRIVATE_KEY,
                configuration.interfaceConfiguration.privateKey.bytes()) &&
            message.appendValue(
                WGDEVICE_A_LISTEN_PORT,
                configuration.interfaceConfiguration.listenPort) &&
            message.appendValue(WGDEVICE_A_FWMARK, firewallMark);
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
        const auto key = complete ? devicePublicKey(configuration) : std::nullopt;
        const auto existing = key ? readDeviceKeys(*family, *owned) : std::nullopt;
        const auto receipt = key ? wireGuardReceiptPrefix(*owned) + keyHex(*key) + '-' +
            keyHex(configuration.peer.publicKey) : std::string{};
        // An AllowedIPs write can move an existing prefix away from another
        // peer. Configure only a fresh device, even when peer keys differ.
        const auto response = existing && !existing->device && existing->peers.empty() &&
                linux_ownership_detail::recordIntent(receipt) && findLinuxOwnedTunnelLink(interfaceName) == owned
            ? transact(
                  NETLINK_GENERIC,
                  message.bytes(),
                  sequence,
                  false)
            : std::nullopt;
        message.wipe();
        return response.has_value();
    }

    [[nodiscard]] bool setPeerKeepalive(const std::string& interfaceName,
        const PublicKey& peerKey, const std::uint16_t interval) override
    {
        const auto family = resolveWireGuardFamily();
        const auto owned = findLinuxOwnedTunnelLink(interfaceName);
        if (!family || !owned || owned->kind != WG_GENL_NAME) return false;
        const auto keys = readDeviceKeys(*family, *owned);
        if (!keys || !keys->device || keys->peers != std::vector{peerKey}) return false;
        const auto prefix = wireGuardReceiptPrefix(*owned);
        const auto records = linux_ownership_detail::listReceipts(prefix);
        if (!records || std::ranges::find(*records,
                prefix + keyHex(*keys->device) + '-' + keyHex(peerKey)) == records->end() ||
            findLinuxOwnedTunnelLink(interfaceName) != owned) return false;
        const auto sequence = nextSequence();
        NetlinkMessage message(*family, NLM_F_REQUEST | NLM_F_ACK, sequence,
            genlmsghdr{.cmd = WG_CMD_SET_DEVICE, .version = WG_GENL_VERSION});
        if (!message.appendValue(WGDEVICE_A_IFINDEX, owned->index)) return false;
        const auto peers = message.beginNested(WGDEVICE_A_PEERS);
        const auto peer = peers ? message.beginNested(0U) : std::nullopt;
        constexpr std::uint32_t flags = WGPEER_F_UPDATE_ONLY;
        return peer && message.appendValue(WGPEER_A_PUBLIC_KEY, peerKey) &&
            message.appendValue(WGPEER_A_FLAGS, flags) &&
            message.appendValue(WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, interval) &&
            message.endNested(*peer) && message.endNested(*peers) &&
            transact(NETLINK_GENERIC, message.bytes(), sequence, false).has_value();
    }

    [[nodiscard]] std::optional<LinuxWireGuardDeviceSnapshot> observe(
        const std::string& interfaceName) override
    {
        const auto family = resolveWireGuardFamily();
        const auto owned = findLinuxOwnedTunnelLink(interfaceName);
        if (!family.has_value() || !owned || owned->kind != WG_GENL_NAME) {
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
        if (!message.appendValue(WGDEVICE_A_IFINDEX, owned->index)) {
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
        if (snapshot.interfaceName != interfaceName || !peerSeen ||
            findLinuxOwnedTunnelLink(interfaceName) != owned) {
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
        const auto links = inspectLinuxTunnelLinks(std::chrono::steady_clock::now() + std::chrono::seconds(2));
        if (!links) return false;
        const auto owned = std::ranges::find(*links, interfaceName, &LinuxOwnedLink::name);
        if (owned == links->end()) return true;
        if (!owned->owned() || !hasLinuxTunnelLinkReceipt(*owned)) return true; // Removal checks staged links.
        return retireLinuxWireGuardConfiguration(*owned, std::chrono::steady_clock::now() + std::chrono::seconds(2));
    }

    [[nodiscard]] bool removeInterface(
        const std::string& interfaceName) override
    {
        if (!isCanonicalLinuxWireGuardInterfaceName(interfaceName)) {
            return false;
        }
        return removeLinuxOwnedTunnelLink(interfaceName);
    }
};

} // namespace

bool retireLinuxWireGuardConfiguration(const LinuxOwnedLink& link,
    const std::chrono::steady_clock::time_point deadline, bool* foreign)
{
    if (foreign) *foreign = false;
    if (link.kind != WG_GENL_NAME) return true;
    const auto family = resolveWireGuardFamily(deadline);
    const auto live = family ? readDeviceKeys(*family, link, deadline) : std::nullopt;
    if (!live) return false;
    if (!link.owned()) {
        // A staged link has no Devour configuration yet, but another
        // controller may have added credentials before alias publication.
        if (foreign) *foreign = live->device.has_value() || !live->peers.empty();
        return true;
    }
    const auto prefix = wireGuardReceiptPrefix(link);
    const auto records = linux_ownership_detail::listReceipts(prefix);
    if (!records || findLinuxOwnedTunnelLink(link.name, deadline) != std::optional(link)) return false;
    const auto matches = [&](const std::string& key, const bool device) {
        constexpr auto keyLength = WireGuardKeyBytes * 2U;
        return std::ranges::any_of(*records, [&](const auto& name) {
            return name.size() == prefix.size() + 2U * keyLength + 1U &&
                name[prefix.size() + keyLength] == '-' &&
                name.compare(prefix.size() + (device ? 0U : keyLength + 1U), keyLength, key) == 0;
        });
    };
    const bool revoke = live->device && matches(keyHex(*live->device), true);
    std::vector<PublicKey> remove;
    for (const auto& peer : live->peers)
        if (matches(keyHex(peer), false)) remove.push_back(peer);
    const auto complete = [&](const DeviceKeys& after) {
        if ((after.device && matches(keyHex(*after.device), true)) ||
            std::ranges::any_of(after.peers, [&](const auto& key) { return matches(keyHex(key), false); }))
            return false;
        if (foreign) *foreign = after.device.has_value() || !after.peers.empty();
        return std::ranges::all_of(*records, linux_ownership_detail::forgetReceipt);
    };
    if (!revoke && remove.empty()) return complete(*live);

    const auto sequence = nextSequence();
    NetlinkMessage request(*family, NLM_F_REQUEST | NLM_F_ACK, sequence,
        genlmsghdr{.cmd = WG_CMD_SET_DEVICE, .version = WG_GENL_VERSION});
    if (!request.appendValue(WGDEVICE_A_IFINDEX, link.index) ||
        (revoke && !request.appendValue(WGDEVICE_A_PRIVATE_KEY, PublicKey{}))) return false;
    if (!remove.empty()) {
        const auto peers = request.beginNested(WGDEVICE_A_PEERS);
        if (!peers) return false;
        for (const auto& key : remove) {
            const auto peer = request.beginNested(0U);
            if (!peer || !request.appendValue(WGPEER_A_PUBLIC_KEY, key) ||
                !request.appendValue(WGPEER_A_FLAGS, std::uint32_t{WGPEER_F_REMOVE_ME}) ||
                !request.endNested(*peer)) return false;
        }
        if (!request.endNested(*peers)) return false;
    }
    if (findLinuxOwnedTunnelLink(link.name, deadline) != std::optional(link) ||
        !transact(NETLINK_GENERIC, request.bytes(), sequence, false, deadline)) return false;
    const auto after = readDeviceKeys(*family, link, deadline);
    return after && findLinuxOwnedTunnelLink(link.name, deadline) == std::optional(link) && complete(*after);
}

std::shared_ptr<ILinuxWireGuardNetlinkApi>
makeLinuxWireGuardNetlinkApi()
{
    return std::make_shared<LinuxWireGuardNetlinkApi>();
}

} // namespace devour::agent

#endif
