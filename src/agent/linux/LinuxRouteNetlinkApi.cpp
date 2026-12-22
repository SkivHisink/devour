#include "agent/linux/LinuxRouteNetlinkApi.h"

#if defined(__linux__)

#include "agent/Hysteria2ClientConfig.h"
#include "agent/OpenVpnClientConfig.h"
#include "agent/linux/LinuxAmneziaWireGuardRuntime.h"
#include "agent/linux/LinuxHysteria2NetworkApi.h"
#include "agent/linux/LinuxNetworkOwnershipFile.h"
#include "agent/linux/LinuxNetworkRestore.h"
#include "agent/linux/LinuxNftGuardRetirement.h"
#include "agent/linux/LinuxNftablesGuardHandover.h"
#include "agent/linux/LinuxTunnelInterfaceApi.h"
#include "agent/linux/LinuxWireGuardVpnAdapter.h"
#include "agent/linux/LinuxXrayRealityRuntime.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/ipv6_route.h>
#include <linux/netlink.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/nexthop.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <ranges>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::size_t NetlinkAlignment = 4U;
constexpr std::size_t MaximumNetlinkMessageBytes = 64U * 1024U;
constexpr std::size_t MaximumNetlinkDatagrams = 64U;
constexpr long NetlinkTimeoutSeconds = 5L;
constexpr std::uint32_t RulePriorityBase = 10000U;
constexpr std::uint32_t RulePriorityInterfaceStride = 100U;
constexpr std::uint32_t RulePriorityIpv6Offset = 40U;
constexpr std::uint32_t RulePriorityMaximumRoutesPerFamily = 32U;
// A receipt or pending intent is also required. This discriminator keeps a delete
// from selecting a different protocol's otherwise matching tuple.
constexpr std::uint8_t DevourRoutingProtocol = 253U;
// Added to Linux UAPI after the Ubuntu 22.04 userspace headers. The running
// kernel may still emit it when sing-tun installs an exact destination port.
constexpr std::uint16_t FibRuleDestinationPortMaskAttribute = 29U;

[[nodiscard]] constexpr std::size_t aligned(
    const std::size_t value) noexcept
{
    return (value + NetlinkAlignment - 1U) & ~(NetlinkAlignment - 1U);
}

[[nodiscard]] constexpr std::size_t familyBytes(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4 ? 4U : 16U;
}

[[nodiscard]] constexpr std::uint8_t nativeFamily(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
}

[[nodiscard]] constexpr std::uint8_t nativeRouteScope(
    const WireGuardAddressFamily family) noexcept
{
    // Linux normalizes device-bound IPv6 routes to global scope, including a
    // default route, while the equivalent IPv4 route remains link-scoped.
    return family == WireGuardAddressFamily::Ipv4
        ? RT_SCOPE_LINK
        : RT_SCOPE_UNIVERSE;
}

[[nodiscard]] std::optional<std::uint32_t> interfaceOrdinal(
    const std::string& name) noexcept
{
    if (name == "rbxr0") {
        return 100U;
    }
    if (name == "rbov0") {
        return 101U;
    }
    if (name == "rbaw0") {
        return 102U;
    }
    if (!isCanonicalLinuxWireGuardInterfaceName(name)) {
        return std::nullopt;
    }
    std::uint32_t value = 0U;
    for (const char character : std::string_view(name).substr(4U)) {
        const std::uint32_t digit =
            static_cast<std::uint32_t>(character - '0');
        if (value > 9U || (value == 9U && digit > 9U)) {
            return std::nullopt;
        }
        value = value * 10U + digit;
    }
    return value <= 99U ? std::optional(value) : std::nullopt;
}

[[nodiscard]] std::optional<std::uint32_t> priorityBase(
    const LinuxWireGuardNetworkPlan& plan,
    const WireGuardAddressFamily family) noexcept
{
    const auto ordinal = interfaceOrdinal(plan.interfaceName);
    if (!ordinal.has_value()) {
        return std::nullopt;
    }
    return RulePriorityBase + *ordinal * RulePriorityInterfaceStride +
        (family == WireGuardAddressFamily::Ipv6
             ? RulePriorityIpv6Offset
             : 0U);
}

class OwnedSocket final {
public:
    explicit OwnedSocket(const int value = -1) noexcept : value_(value) {}
    OwnedSocket(const OwnedSocket&) = delete;
    OwnedSocket& operator=(const OwnedSocket&) = delete;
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
        auto* value = header();
        value->nlmsg_len = static_cast<std::uint32_t>(
            sizeof(nlmsghdr) + sizeof(Payload));
        value->nlmsg_type = type;
        value->nlmsg_flags = flags;
        value->nlmsg_seq = sequence;
        value->nlmsg_pid = 0U;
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
                payload.data(), payload.size());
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

    [[nodiscard]] std::span<const std::uint8_t> bytes() const noexcept
    {
        return {bytes_.data(), header()->nlmsg_len};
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

struct NetlinkExchange {
    bool complete{false};
    int error{0};
    std::vector<std::vector<std::uint8_t>> messages;
};

using NetlinkDeadline = std::chrono::steady_clock::time_point;

[[nodiscard]] bool setNetlinkTimeout(const int descriptor, const int option,
    const NetlinkDeadline deadline)
{
    const auto cap = std::chrono::seconds(NetlinkTimeoutSeconds);
    const auto remaining = deadline == NetlinkDeadline::max()
        ? std::chrono::duration_cast<std::chrono::microseconds>(cap)
        : std::chrono::ceil<std::chrono::microseconds>((std::min)(
              std::chrono::steady_clock::duration(cap), deadline - std::chrono::steady_clock::now()));
    if (remaining <= std::chrono::microseconds::zero()) return false;
    const auto wholeSeconds = std::chrono::duration_cast<std::chrono::seconds>(remaining);
    const timeval timeout{
        .tv_sec = static_cast<decltype(timeval::tv_sec)>(wholeSeconds.count()),
        .tv_usec = static_cast<decltype(timeval::tv_usec)>((remaining - wholeSeconds).count()),
    };
    return setsockopt(descriptor, SOL_SOCKET, option, &timeout, sizeof(timeout)) == 0;
}

[[nodiscard]] std::uint32_t nextSequence() noexcept
{
    static std::atomic<std::uint32_t> sequence{1U};
    std::uint32_t value = sequence.fetch_add(1U, std::memory_order_relaxed);
    if (value == 0U) {
        value = sequence.fetch_add(1U, std::memory_order_relaxed);
    }
    return value;
}

[[nodiscard]] NetlinkExchange exchange(
    const std::span<const std::uint8_t> request,
    const std::uint32_t sequence,
    const bool dump, const int protocol = NETLINK_ROUTE,
    const NetlinkDeadline deadline = NetlinkDeadline::max(),
    const std::span<const std::uint32_t> echoes = {})
{
    OwnedSocket socket(::socket(
        AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol));
    if (!socket) {
        return {};
    }
    if (!setNetlinkTimeout(socket.get(), SO_SNDTIMEO, deadline)) {
        return {};
    }
    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    if (bind(
            socket.get(), reinterpret_cast<const sockaddr*>(&local),
            sizeof(local)) != 0) {
        return {};
    }
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    const ssize_t sent = sendto(
        socket.get(), request.data(), request.size(), 0,
        reinterpret_cast<const sockaddr*>(&kernel), sizeof(kernel));
    if (sent < 0 || static_cast<std::size_t>(sent) != request.size()) {
        return {};
    }

    NetlinkExchange result;
    const bool expectEcho = !dump &&
        (reinterpret_cast<const nlmsghdr*>(request.data())->nlmsg_flags & NLM_F_ECHO) != 0U;
    const auto expected = echoes.empty() ? static_cast<std::size_t>(expectEcho) : echoes.size();
    bool acknowledged = false;
    std::array<std::uint8_t, MaximumNetlinkMessageBytes> buffer{};
    for (std::size_t datagram = 0U;
         datagram < MaximumNetlinkDatagrams;
         ++datagram) {
        if (!setNetlinkTimeout(socket.get(), SO_RCVTIMEO, deadline)) return {};
        sockaddr_nl sender{};
        iovec input{.iov_base = buffer.data(), .iov_len = buffer.size()};
        msghdr message{
            .msg_name = &sender,
            .msg_namelen = sizeof(sender),
            .msg_iov = &input,
            .msg_iovlen = 1U,
            .msg_control = nullptr,
            .msg_controllen = 0U,
            .msg_flags = 0,
        };
        const ssize_t received = recvmsg(socket.get(), &message, 0);
        if (received <= 0 || sender.nl_pid != 0U ||
            (message.msg_flags & MSG_TRUNC) != 0) {
            return {};
        }
        std::size_t remaining = static_cast<std::size_t>(received);
        for (auto* header = reinterpret_cast<const nlmsghdr*>(buffer.data());
             NLMSG_OK(header, remaining);
             header = NLMSG_NEXT(header, remaining)) {
            if (header->nlmsg_seq != sequence &&
                std::ranges::find(echoes, header->nlmsg_seq) == echoes.end() &&
                !(protocol == NETLINK_NETFILTER && header->nlmsg_type == NLMSG_ERROR)) {
                std::fprintf(
                    stderr,
                    "Devour Linux route netlink response ignored: "
                    "expected_sequence=%u actual_sequence=%u\n",
                    sequence,
                    header->nlmsg_seq);
                continue;
            }
            if ((header->nlmsg_flags & NLM_F_DUMP_INTR) != 0) return {};
            if (header->nlmsg_type == NLMSG_ERROR) {
                if (header->nlmsg_len < NLMSG_LENGTH(sizeof(nlmsgerr))) {
                    return {};
                }
                const auto* error = reinterpret_cast<const nlmsgerr*>(
                    NLMSG_DATA(header));
                if (error->error != 0) {
                    result.error = -error->error;
                    return result;
                }
                if (!dump && header->nlmsg_seq == sequence) {
                    acknowledged = true;
                    if (result.messages.size() == expected) {
                        result.complete = true;
                        return result;
                    }
                }
                continue;
            }
            if (header->nlmsg_type == NLMSG_DONE) {
                if (header->nlmsg_len >= NLMSG_LENGTH(sizeof(int))) {
                    int dumpError = 0;
                    std::memcpy(&dumpError, NLMSG_DATA(header), sizeof(dumpError));
                    if (dumpError != 0) {
                        result.error = dumpError < 0 ? -dumpError : dumpError;
                        return result;
                    }
                }
                result.complete = dump;
                return result;
            }
            // Batch commit can echo a separate NEWGEN notification using
            // the first operation's sequence. It is not a creation receipt.
            if (!echoes.empty() && header->nlmsg_type == ((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_NEWGEN))
                continue;
            result.messages.emplace_back(
                reinterpret_cast<const std::uint8_t*>(header),
                reinterpret_cast<const std::uint8_t*>(header) +
                    header->nlmsg_len);
            if (acknowledged && result.messages.size() == expected) {
                result.complete = true;
                return result;
            }
        }
    }
    return {};
}

[[nodiscard]] bool notFoundError(const int error) noexcept
{
    return error == ENOENT || error == ESRCH ||
        error == EADDRNOTAVAIL;
}

[[nodiscard]] bool mutationSucceeded(
    const NetlinkExchange& result,
    const bool removing) noexcept
{
    const bool succeeded =
        result.complete || (removing && notFoundError(result.error));
    if (!succeeded) {
        std::fprintf(
            stderr,
            "Devour Linux route netlink mutation failed: removing=%d "
            "complete=%d error=%d\n",
            removing ? 1 : 0,
            result.complete ? 1 : 0,
            result.error);
    }
    return succeeded;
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
    std::memcpy(&value, bytes.data(), sizeof(value));
    return true;
}

[[nodiscard]] std::span<const std::uint8_t> addressBytes(
    const WireGuardIpAddress& address) noexcept
{
    return {address.bytes.data(), familyBytes(address.family)};
}

[[nodiscard]] bool mutateLink(
    const unsigned int index,
    const std::uint16_t mtu)
{
    if (index > static_cast<unsigned int>(
                    (std::numeric_limits<int>::max)())) {
        return false;
    }
    const std::uint32_t sequence = nextSequence();
    ifinfomsg link{};
    link.ifi_family = AF_UNSPEC;
    link.ifi_index = static_cast<int>(index);
    link.ifi_flags = IFF_UP;
    link.ifi_change = IFF_UP;
    NetlinkMessage message(
        RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, sequence, link);
    const std::uint32_t nativeMtu = mtu;
    if (!message.appendValue(IFLA_MTU, nativeMtu)) {
        return false;
    }
    const auto result = exchange(message.bytes(), sequence, false);
    if (!result.complete) {
        std::fprintf(
            stderr,
            "Devour Linux route link mutation failed: error=%d\n",
            result.error);
    }
    return result.complete;
}

[[nodiscard]] bool mutateAddress(const LinuxOwnedLink& link, const WireGuardIpPrefix& prefix);

[[nodiscard]] bool commitAddressWithMetric(
    const unsigned int index,
    const WireGuardIpPrefix& prefix,
    const std::uint32_t metric)
{
    const std::uint32_t sequence = nextSequence();
    ifaddrmsg address{};
    address.ifa_family = nativeFamily(prefix.address.family);
    address.ifa_prefixlen = prefix.prefixLength;
    address.ifa_scope = RT_SCOPE_UNIVERSE;
    address.ifa_index = index;
    const std::uint16_t flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    NetlinkMessage message(
        RTM_NEWADDR, flags, sequence, address);
    if (!message.append(IFA_LOCAL, addressBytes(prefix.address)) ||
        !message.append(IFA_ADDRESS, addressBytes(prefix.address)) ||
        !message.appendValue(IFA_RT_PRIORITY, metric)) {
        return false;
    }
    return mutationSucceeded(
        exchange(message.bytes(), sequence, false), false);
}

[[nodiscard]] bool commitRoutingCreation(const std::string& interfaceName,
    const NetlinkMessage& message, std::uint32_t sequence);
[[nodiscard]] bool canRecordRouting(const std::string& name);

[[nodiscard]] bool mutateRoute(
    const std::string& interfaceName,
    const unsigned int index,
    const std::uint32_t table,
    const WireGuardIpPrefix& prefix,
    const bool throwRoute = false)
{
    const std::uint32_t sequence = nextSequence();
    rtmsg route{};
    route.rtm_family = nativeFamily(prefix.address.family);
    route.rtm_dst_len = prefix.prefixLength;
    route.rtm_table = RT_TABLE_UNSPEC;
    route.rtm_protocol = DevourRoutingProtocol;
    route.rtm_scope = throwRoute ? RT_SCOPE_UNIVERSE : nativeRouteScope(prefix.address.family);
    route.rtm_type = throwRoute ? RTN_THROW : RTN_UNICAST;
    const std::uint16_t flags =
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ECHO;
    NetlinkMessage message(
        RTM_NEWROUTE, flags, sequence, route);
    bool complete = message.appendValue(RTA_TABLE, table) &&
        (throwRoute || message.appendValue(RTA_OIF, index));
    if (prefix.prefixLength != 0U) {
        complete = complete &&
            message.append(RTA_DST, addressBytes(prefix.address));
    }
    return complete && commitRoutingCreation(interfaceName, message, sequence);
}

[[nodiscard]] bool mutateRule(
    const std::string& interfaceName,
    const WireGuardAddressFamily family,
    const std::uint32_t table,
    const std::uint32_t priority,
    const std::optional<std::uint32_t> firewallMark,
    const std::optional<WireGuardIpPrefix>& destination)
{
    const std::uint32_t sequence = nextSequence();
    fib_rule_hdr rule{};
    rule.family = nativeFamily(family);
    rule.action = FR_ACT_TO_TBL;
    if (destination.has_value()) {
        rule.dst_len = destination->prefixLength;
    }
    const std::uint16_t flags =
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ECHO;
    NetlinkMessage message(
        RTM_NEWRULE, flags, sequence, rule);
    bool complete = message.appendValue(FRA_TABLE, table) &&
        message.appendValue(FRA_PRIORITY, priority) &&
        message.appendValue(FRA_PROTOCOL, DevourRoutingProtocol);
    if (firewallMark.has_value()) {
        const std::uint32_t mask =
            (std::numeric_limits<std::uint32_t>::max)();
        complete = complete &&
            message.appendValue(FRA_FWMARK, *firewallMark) &&
            message.appendValue(FRA_FWMASK, mask);
    }
    if (destination.has_value() && destination->prefixLength != 0U) {
        complete = complete &&
            message.append(FRA_DST, addressBytes(destination->address));
    }
    return complete && commitRoutingCreation(interfaceName, message, sequence);
}

template <typename Payload>
[[nodiscard]] NetlinkExchange dump(
    const std::uint16_t type,
    const Payload& payload, const NetlinkDeadline deadline = NetlinkDeadline::max())
{
    const std::uint32_t sequence = nextSequence();
    NetlinkMessage message(
        type, NLM_F_REQUEST | NLM_F_DUMP, sequence, payload);
    return exchange(message.bytes(), sequence, true, NETLINK_ROUTE, deadline);
}

struct RouteSnapshot {
    WireGuardIpPrefix destination;
    std::uint32_t table{0U};
    unsigned int interfaceIndex{0U};

    [[nodiscard]] bool operator==(const RouteSnapshot&) const noexcept =
        default;
};

struct RuleSnapshot {
    WireGuardAddressFamily family{WireGuardAddressFamily::Ipv4};
    WireGuardIpPrefix destination;
    std::uint32_t table{0U};
    std::uint32_t priority{0U};
    std::optional<std::uint32_t> firewallMark;

    [[nodiscard]] bool operator==(const RuleSnapshot&) const noexcept =
        default;
};

[[nodiscard]] bool parsePrefixAddress(
    const std::span<const std::uint8_t> bytes,
    const WireGuardAddressFamily family,
    WireGuardIpAddress& address)
{
    if (bytes.size() != familyBytes(family)) {
        return false;
    }
    address.family = family;
    std::copy(bytes.begin(), bytes.end(), address.bytes.begin());
    return true;
}

[[nodiscard]] std::optional<WireGuardAddressFamily> wireGuardFamily(
    const std::uint8_t family) noexcept
{
    if (family == AF_INET) {
        return WireGuardAddressFamily::Ipv4;
    }
    if (family == AF_INET6) {
        return WireGuardAddressFamily::Ipv6;
    }
    return std::nullopt;
}

[[nodiscard]] bool observeLink(
    const unsigned int index,
    const std::uint16_t expectedMtu)
{
    ifinfomsg request{};
    request.ifi_family = AF_UNSPEC;
    const auto response = dump(RTM_GETLINK, request);
    if (!response.complete) {
        return false;
    }
    std::size_t matches = 0U;
    for (const auto& bytes : response.messages) {
        if (bytes.size() < NLMSG_LENGTH(sizeof(ifinfomsg))) {
            return false;
        }
        const auto* header = reinterpret_cast<const nlmsghdr*>(bytes.data());
        if (header->nlmsg_type != RTM_NEWLINK) {
            continue;
        }
        const auto* link = reinterpret_cast<const ifinfomsg*>(
            NLMSG_DATA(header));
        if (link->ifi_index != static_cast<int>(index)) {
            continue;
        }
        std::uint32_t mtu = 0U;
        bool haveMtu = false;
        const auto attributes = std::span<const std::uint8_t>(
            bytes.data() + NLMSG_LENGTH(sizeof(ifinfomsg)),
            header->nlmsg_len - NLMSG_LENGTH(sizeof(ifinfomsg)));
        if (!forEachAttribute(
                attributes,
                [&](const std::uint16_t type, const auto value) {
                    if (type != IFLA_MTU) {
                        return true;
                    }
                    if (haveMtu || !readValue(value, mtu)) {
                        return false;
                    }
                    haveMtu = true;
                    return true;
                }) ||
            !haveMtu || mtu != expectedMtu ||
            (link->ifi_flags & IFF_UP) == 0U) {
            return false;
        }
        ++matches;
    }
    return matches == 1U;
}

struct ObservedLinkAddress {
    WireGuardIpPrefix prefix;
    std::uint32_t metric{};
    unsigned char flags{};
    std::optional<WireGuardIpAddress> peer{};
};

[[nodiscard]] bool hasAddressReceipt(const LinuxOwnedLink& link, const ObservedLinkAddress& address);

[[nodiscard]] std::optional<std::vector<ObservedLinkAddress>> readLinkAddresses(
    const unsigned int index, const NetlinkDeadline deadline)
{
    ifaddrmsg request{};
    request.ifa_family = AF_UNSPEC;
    const auto response = dump(RTM_GETADDR, request, deadline);
    if (!response.complete) {
        return std::nullopt;
    }
    std::vector<ObservedLinkAddress> observed;
    for (const auto& bytes : response.messages) {
        if (bytes.size() < NLMSG_LENGTH(sizeof(ifaddrmsg))) {
            return std::nullopt;
        }
        const auto* header = reinterpret_cast<const nlmsghdr*>(bytes.data());
        if (header->nlmsg_type != RTM_NEWADDR) {
            continue;
        }
        const auto* address = reinterpret_cast<const ifaddrmsg*>(
            NLMSG_DATA(header));
        if (address->ifa_index != index) {
            continue;
        }
        const auto family = wireGuardFamily(address->ifa_family);
        if (!family.has_value()) {
            continue;
        }
        WireGuardIpPrefix prefix{
            .address = {.family = *family},
            .prefixLength = address->ifa_prefixlen,
        };
        std::optional<WireGuardIpAddress> local;
        std::optional<WireGuardIpAddress> peer;
        bool haveMetric = false;
        std::uint32_t metric = 0U;
        const auto attributes = std::span<const std::uint8_t>(
            bytes.data() + NLMSG_LENGTH(sizeof(ifaddrmsg)),
            header->nlmsg_len - NLMSG_LENGTH(sizeof(ifaddrmsg)));
        if (!forEachAttribute(
                attributes,
                [&](const std::uint16_t type, const auto value) {
                    if (type == IFA_RT_PRIORITY) {
                        if (std::exchange(haveMetric, true) || value.size() != sizeof(metric)) return false;
                        std::memcpy(&metric, value.data(), sizeof(metric));
                        return true;
                    }
                    if (type != IFA_LOCAL && type != IFA_ADDRESS) {
                        return true;
                    }
                    WireGuardIpAddress candidate{.family = *family};
                    auto& endpoint = type == IFA_LOCAL ? local : peer;
                    if (endpoint || !parsePrefixAddress(value, *family, candidate)) {
                        return false;
                    }
                    endpoint = candidate;
                    return true;
                })) {
            return std::nullopt;
        }
        if (!local && !peer) return std::nullopt;
        prefix.address = local ? *local : *peer;
        if (peer == prefix.address) peer.reset();
        observed.push_back({prefix, metric, address->ifa_flags, peer});
    }
    return observed;
}

[[nodiscard]] bool observeAddresses(const LinuxOwnedLink& link, const std::vector<WireGuardIpPrefix>& expected)
{
    const auto observed = readLinkAddresses(link.index, NetlinkDeadline::max());
    return observed && std::ranges::all_of(expected, [&](const auto& prefix) {
        return std::ranges::count_if(*observed, [&](const auto& address) {
            return address.prefix == prefix && hasAddressReceipt(link, address);
        }) == 1;
    });
}

enum class OwnedRouteVerdict { Ignored, Owned, Rejected, Malformed };

struct OwnedRouteObservation {
    OwnedRouteVerdict verdict{OwnedRouteVerdict::Malformed};
    RouteSnapshot snapshot{};
};

// One RTM_NEWROUTE dump message against the owned table of `plan`. Pure, so
// the wire tests can feed synthetic kernel replies.
[[nodiscard]] OwnedRouteObservation classifyOwnedRoute(
    const std::vector<std::uint8_t>& bytes,
    const unsigned int index,
    const LinuxWireGuardNetworkPlan& plan)
{
    if (bytes.size() < NLMSG_LENGTH(sizeof(rtmsg))) {
        return {};
    }
    const auto* header = reinterpret_cast<const nlmsghdr*>(bytes.data());
    if (header->nlmsg_type != RTM_NEWROUTE) {
        return {.verdict = OwnedRouteVerdict::Ignored};
    }
    if (header->nlmsg_len < NLMSG_LENGTH(sizeof(rtmsg)) ||
        header->nlmsg_len > bytes.size()) {
        return {};
    }
    const auto* route = reinterpret_cast<const rtmsg*>(NLMSG_DATA(header));
    const auto family = wireGuardFamily(route->rtm_family);
    if (!family.has_value()) {
        return {.verdict = OwnedRouteVerdict::Ignored};
    }
    // A non-strict dump also returns the kernel's PMTU/redirect exceptions
    // (IPv4 fnhe, IPv6 RTF_CACHE) under the table of the route they hang on.
    // They are a cache, not configuration: an ICMP "fragmentation needed" for
    // a destination inside the tunnel must not fail this observation.
    if ((route->rtm_flags & RTM_F_CLONED) != 0U) {
        return {.verdict = OwnedRouteVerdict::Ignored};
    }
    RouteSnapshot snapshot{
        .destination = {
            .address = {.family = *family},
            .prefixLength = route->rtm_dst_len,
        },
        .table = route->rtm_table,
    };
    bool haveDestination = route->rtm_dst_len == 0U;
    const auto attributes = std::span<const std::uint8_t>(
        bytes.data() + NLMSG_LENGTH(sizeof(rtmsg)),
        header->nlmsg_len - NLMSG_LENGTH(sizeof(rtmsg)));
    if (!forEachAttribute(
            attributes,
            [&](const std::uint16_t type, const auto value) {
                switch (type) {
                case RTA_TABLE:
                    return readValue(value, snapshot.table);
                case RTA_OIF:
                    return readValue(value, snapshot.interfaceIndex);
                case RTA_DST:
                    if (haveDestination) {
                        return false;
                    }
                    haveDestination = parsePrefixAddress(
                        value, *family, snapshot.destination.address);
                    return haveDestination;
                default:
                    return true;
                }
            })) {
        return {};
    }
    if (snapshot.table != plan.routingTable) {
        return {.verdict = OwnedRouteVerdict::Ignored};
    }
    if (!haveDestination || route->rtm_protocol != DevourRoutingProtocol ||
        route->rtm_scope != nativeRouteScope(*family) ||
        route->rtm_type != RTN_UNICAST ||
        snapshot.interfaceIndex != index) {
        std::fprintf(
            stderr,
            "Devour Linux route observation rejected owned-table "
            "entry: family=%u prefix=%u protocol=%u scope=%u "
            "type=%u interface=%u expected_interface=%u\n",
            static_cast<unsigned int>(route->rtm_family),
            static_cast<unsigned int>(route->rtm_dst_len),
            static_cast<unsigned int>(route->rtm_protocol),
            static_cast<unsigned int>(route->rtm_scope),
            static_cast<unsigned int>(route->rtm_type),
            snapshot.interfaceIndex,
            index);
        return {.verdict = OwnedRouteVerdict::Rejected};
    }
    return {.verdict = OwnedRouteVerdict::Owned, .snapshot = snapshot};
}

[[nodiscard]] bool observeRoutes(
    const unsigned int index,
    const LinuxWireGuardNetworkPlan& plan)
{
    rtmsg request{};
    request.rtm_family = AF_UNSPEC;
    const auto response = dump(RTM_GETROUTE, request);
    if (!response.complete) {
        return false;
    }
    std::vector<RouteSnapshot> observed;
    for (const auto& bytes : response.messages) {
        const auto classified = classifyOwnedRoute(bytes, index, plan);
        switch (classified.verdict) {
        case OwnedRouteVerdict::Ignored:
            continue;
        case OwnedRouteVerdict::Owned:
            observed.push_back(classified.snapshot);
            continue;
        case OwnedRouteVerdict::Rejected:
        case OwnedRouteVerdict::Malformed:
            return false;
        }
        return false;
    }
    std::vector<RouteSnapshot> expected;
    expected.reserve(plan.routes.size());
    for (const auto& route : plan.routes) {
        expected.push_back({
            .destination = route,
            .table = plan.routingTable,
            .interfaceIndex = index,
        });
    }
    const bool exact = std::ranges::is_permutation(observed, expected);
    if (!exact) {
        std::fprintf(
            stderr,
            "Devour Linux route observation mismatch: observed=%zu "
            "expected=%zu\n",
            observed.size(),
            expected.size());
    }
    return exact;
}

[[nodiscard]] std::vector<RuleSnapshot> expectedRules(
    const LinuxWireGuardNetworkPlan& plan)
{
    std::vector<RuleSnapshot> expected;
    for (const auto family : {
             WireGuardAddressFamily::Ipv4,
             WireGuardAddressFamily::Ipv6}) {
        const auto base = priorityBase(plan, family);
        if (!base.has_value()) {
            return {};
        }
        const bool present = std::ranges::any_of(
            plan.routes,
            [&](const WireGuardIpPrefix& route) {
                return route.address.family == family;
            });
        if (!present) {
            continue;
        }
        expected.push_back({
            .family = family,
            .destination = {.address = {.family = family}},
            .table = RT_TABLE_MAIN,
            .priority = *base,
            .firewallMark = plan.firewallMark,
        });
        std::uint32_t offset = 1U;
        for (const auto& route : plan.routes) {
            if (route.address.family != family) {
                continue;
            }
            expected.push_back({
                .family = family,
                .destination = route,
                .table = plan.routingTable,
                .priority = *base + offset,
                .firewallMark = {},
            });
            ++offset;
        }
    }
    return expected;
}

[[nodiscard]] bool observeRules(const LinuxWireGuardNetworkPlan& plan)
{
    fib_rule_hdr request{};
    request.family = AF_UNSPEC;
    const auto response = dump(RTM_GETRULE, request);
    if (!response.complete) {
        return false;
    }
    const auto expected = expectedRules(plan);
    if (expected.empty()) {
        return false;
    }
    std::vector<RuleSnapshot> observed;
    for (const auto& bytes : response.messages) {
        if (bytes.size() < NLMSG_LENGTH(sizeof(fib_rule_hdr))) {
            return false;
        }
        const auto* header = reinterpret_cast<const nlmsghdr*>(bytes.data());
        if (header->nlmsg_type != RTM_NEWRULE) {
            continue;
        }
        const auto* rule = reinterpret_cast<const fib_rule_hdr*>(
            NLMSG_DATA(header));
        const auto family = wireGuardFamily(rule->family);
        if (!family.has_value()) {
            continue;
        }
        RuleSnapshot snapshot{
            .family = *family,
            .destination = {
                .address = {.family = *family},
                .prefixLength = rule->dst_len,
            },
            .table = rule->table,
            .priority = 0U,
            .firewallMark = {},
        };
        std::optional<std::uint32_t> markMask;
        std::optional<std::uint8_t> protocol;
        bool haveDestination = rule->dst_len == 0U;
        const auto attributes = std::span<const std::uint8_t>(
            bytes.data() + NLMSG_LENGTH(sizeof(fib_rule_hdr)),
            header->nlmsg_len - NLMSG_LENGTH(sizeof(fib_rule_hdr)));
        if (!forEachAttribute(
                attributes,
                [&](const std::uint16_t type, const auto value) {
                    switch (type) {
                    case FRA_TABLE:
                        return readValue(value, snapshot.table);
                    case FRA_PRIORITY:
                        return readValue(value, snapshot.priority);
                    case FRA_PROTOCOL:
                        return !protocol && readValue(value, protocol.emplace());
                    case FRA_FWMARK: {
                        std::uint32_t mark = 0U;
                        if (!readValue(value, mark)) {
                            return false;
                        }
                        snapshot.firewallMark = mark;
                        return true;
                    }
                    case FRA_FWMASK: {
                        std::uint32_t mask = 0U;
                        if (!readValue(value, mask)) {
                            return false;
                        }
                        markMask = mask;
                        return true;
                    }
                    case FRA_DST:
                        if (haveDestination) {
                            return false;
                        }
                        haveDestination = parsePrefixAddress(
                            value, *family, snapshot.destination.address);
                        return haveDestination;
                    default:
                        return true;
                    }
                })) {
            return false;
        }
        const auto base = priorityBase(plan, *family);
        if (!base.has_value()) {
            return false;
        }
        const bool ownedPriority = snapshot.priority >= *base &&
            snapshot.priority <= *base +
                RulePriorityMaximumRoutesPerFamily;
        const bool ownedTable = snapshot.table == plan.routingTable;
        if (!ownedPriority && !ownedTable) {
            continue;
        }
        if (!haveDestination || rule->action != FR_ACT_TO_TBL || protocol != DevourRoutingProtocol ||
            (snapshot.firewallMark.has_value() &&
             markMask != (std::numeric_limits<std::uint32_t>::max)()) ||
            (!snapshot.firewallMark.has_value() && markMask.has_value())) {
            return false;
        }
        observed.push_back(snapshot);
    }
    return std::ranges::is_permutation(observed, expected);
}

[[nodiscard]] bool addRules(const LinuxWireGuardNetworkPlan& plan)
{
    auto rules = expectedRules(plan);
    if (rules.empty()) {
        return false;
    }
    for (const auto& rule : rules) {
        const std::optional<WireGuardIpPrefix> destination =
            rule.firewallMark.has_value()
            ? std::nullopt
            : std::optional(rule.destination);
        if (!mutateRule(plan.interfaceName, rule.family, rule.table, rule.priority,
                rule.firewallMark, destination)) return false;
    }
    return true;
}

enum class HysteriaPolicyRuleKind : std::uint8_t {
    Ipv4TunnelAddress = 0U,
    Ipv4IcmpBypass,
    Ipv4DnsMain,
    Ipv4TunnelTable,
    Ipv4Terminal,
    Ipv6IcmpBypass,
    Ipv6DnsMain,
    Ipv6TunnelTable,
    Ipv6Terminal,
    Count,
};

struct HysteriaPolicyRule {
    WireGuardAddressFamily family{WireGuardAddressFamily::Ipv4};
    std::uint8_t action{0U};
    std::uint32_t flags{0U};
    std::uint32_t table{0U};
    std::uint32_t priority{0U};
    std::uint8_t destinationLength{0U};
    std::optional<WireGuardIpAddress> destination;
    std::optional<std::uint8_t> ipProtocol;
    std::optional<std::uint32_t> gotoPriority;
    std::optional<std::uint32_t> suppressPrefixLength;
    std::optional<std::pair<std::uint16_t, std::uint16_t>> destinationPorts;
    std::optional<std::uint16_t> destinationPortMask;
    std::vector<std::uint8_t> message;
};

[[nodiscard]] bool noHysteriaRuleSelectors(
    const HysteriaPolicyRule& rule) noexcept
{
    return !rule.destination.has_value() && !rule.ipProtocol.has_value() &&
        !rule.gotoPriority.has_value() &&
        !rule.suppressPrefixLength.has_value() &&
        !rule.destinationPorts.has_value() &&
        !rule.destinationPortMask.has_value();
}

[[nodiscard]] std::optional<HysteriaPolicyRule> parseHysteriaPolicyRule(
    const std::vector<std::uint8_t>& bytes)
{
    if (bytes.size() < NLMSG_LENGTH(sizeof(fib_rule_hdr))) {
        return std::nullopt;
    }
    const auto* header = reinterpret_cast<const nlmsghdr*>(bytes.data());
    if (header->nlmsg_type != RTM_NEWRULE ||
        header->nlmsg_len < NLMSG_LENGTH(sizeof(fib_rule_hdr)) ||
        header->nlmsg_len > bytes.size()) {
        return std::nullopt;
    }
    const auto* native = reinterpret_cast<const fib_rule_hdr*>(
        NLMSG_DATA(header));
    const auto family = wireGuardFamily(native->family);
    if (!family.has_value()) {
        return std::nullopt;
    }
    HysteriaPolicyRule result{
        .family = *family,
        .action = native->action,
        .flags = native->flags,
        .table = native->table,
        .destinationLength = native->dst_len,
        .destination = {},
        .ipProtocol = {},
        .gotoPriority = {},
        .suppressPrefixLength = {},
        .destinationPorts = {},
        .destinationPortMask = {},
        .message = std::vector<std::uint8_t>(
            bytes.begin(), bytes.begin() + header->nlmsg_len),
    };
    if (native->src_len != 0U || native->tos != 0U) {
        return std::nullopt;
    }
    bool havePriority = false;
    bool haveTable = native->table != RT_TABLE_UNSPEC &&
        native->table != RT_TABLE_COMPAT;
    bool sawTableAttribute = false;
    bool haveDestination = false;
    const auto attributes = std::span<const std::uint8_t>(
        bytes.data() + NLMSG_LENGTH(sizeof(fib_rule_hdr)),
        header->nlmsg_len - NLMSG_LENGTH(sizeof(fib_rule_hdr)));
    const bool parsed = forEachAttribute(
        attributes,
        [&](const std::uint16_t type, const auto value) {
            switch (type) {
            case FRA_TABLE: {
                std::uint32_t table = 0U;
                if (sawTableAttribute || !readValue(value, table) ||
                    (haveTable && result.table != table)) {
                    return false;
                }
                result.table = table;
                haveTable = true;
                sawTableAttribute = true;
                return true;
            }
            case FRA_PRIORITY:
                if (havePriority || !readValue(value, result.priority)) {
                    return false;
                }
                havePriority = true;
                return true;
            case FRA_DST: {
                WireGuardIpAddress destination{.family = *family};
                if (haveDestination || native->dst_len == 0U ||
                    !parsePrefixAddress(value, *family, destination)) {
                    return false;
                }
                result.destination = destination;
                haveDestination = true;
                return true;
            }
            case FRA_IP_PROTO: {
                std::uint8_t protocol = 0U;
                if (result.ipProtocol.has_value() ||
                    !readValue(value, protocol)) {
                    return false;
                }
                result.ipProtocol = protocol;
                return true;
            }
            case FRA_GOTO: {
                std::uint32_t priority = 0U;
                if (result.gotoPriority.has_value() ||
                    !readValue(value, priority)) {
                    return false;
                }
                result.gotoPriority = priority;
                return true;
            }
            case FRA_SUPPRESS_PREFIXLEN: {
                std::uint32_t length = 0U;
                if (result.suppressPrefixLength.has_value() ||
                    !readValue(value, length)) {
                    return false;
                }
                if (length !=
                    (std::numeric_limits<std::uint32_t>::max)()) {
                    result.suppressPrefixLength = length;
                }
                return true;
            }
            case FRA_DPORT_RANGE: {
                fib_rule_port_range ports{};
                if (result.destinationPorts.has_value() ||
                    !readValue(value, ports)) {
                    return false;
                }
                result.destinationPorts = std::pair{
                    ports.start, ports.end};
                return true;
            }
            case FibRuleDestinationPortMaskAttribute: {
                std::uint16_t mask = 0U;
                if (result.destinationPortMask.has_value() ||
                    !readValue(value, mask)) {
                    return false;
                }
                result.destinationPortMask = mask;
                return true;
            }
            case FRA_PROTOCOL: {
                std::uint8_t protocol = 0U;
                return readValue(value, protocol) && protocol == 0U;
            }
            case FRA_PAD:
                return value.empty();
            default:
                std::fprintf(
                    stderr,
                    "Devour Hysteria policy rule has unsupported "
                    "attribute: type=%u bytes=%zu\n",
                    static_cast<unsigned int>(type), value.size());
                return false;
            }
        });
    if (!parsed || !havePriority ||
        haveDestination != (native->dst_len != 0U)) {
        return std::nullopt;
    }
    return result;
}

[[nodiscard]] bool isHysteriaTunnelAddress(
    const HysteriaPolicyRule& rule) noexcept
{
    return rule.family == WireGuardAddressFamily::Ipv4 &&
        rule.priority == 9000U && rule.action == FR_ACT_TO_TBL &&
        rule.flags == 0U && rule.table > 255U &&
        rule.destinationLength == 30U && rule.destination.has_value() &&
        rule.destination->bytes[0] == 100U &&
        rule.destination->bytes[1] == 100U &&
        rule.destination->bytes[2] == 100U &&
        rule.destination->bytes[3] == 100U &&
        !rule.ipProtocol.has_value() && !rule.gotoPriority.has_value() &&
        !rule.suppressPrefixLength.has_value() &&
        !rule.destinationPorts.has_value() &&
        !rule.destinationPortMask.has_value();
}

[[nodiscard]] bool isHysteriaIcmpBypass(
    const HysteriaPolicyRule& rule,
    const WireGuardAddressFamily family) noexcept
{
    const std::uint8_t protocol = family == WireGuardAddressFamily::Ipv4
        ? static_cast<std::uint8_t>(IPPROTO_ICMP)
        : static_cast<std::uint8_t>(IPPROTO_ICMPV6);
    const std::uint32_t priority = family == WireGuardAddressFamily::Ipv4
        ? 9001U
        : 9000U;
    return rule.family == family && rule.priority == priority &&
        rule.action == FR_ACT_GOTO && rule.flags == 0U &&
        rule.destinationLength == 0U && rule.ipProtocol == protocol &&
        rule.gotoPriority == 9010U &&
        !rule.destination.has_value() &&
        !rule.suppressPrefixLength.has_value() &&
        !rule.destinationPorts.has_value() &&
        !rule.destinationPortMask.has_value();
}

[[nodiscard]] bool isHysteriaDnsMain(
    const HysteriaPolicyRule& rule,
    const WireGuardAddressFamily family) noexcept
{
    const std::uint32_t priority = family == WireGuardAddressFamily::Ipv4
        ? 9002U
        : 9001U;
    return rule.family == family && rule.priority == priority &&
        rule.action == FR_ACT_TO_TBL && rule.flags == FIB_RULE_INVERT &&
        rule.table == RT_TABLE_MAIN && rule.destinationLength == 0U &&
        rule.suppressPrefixLength == 0U &&
        rule.destinationPorts ==
            std::pair<std::uint16_t, std::uint16_t>{53U, 53U} &&
        // Older kernels encode an exact destination port as a singleton
        // range without FRA_DPORT_MASK. Newer kernels also emit the full
        // mask. Both forms still require exactly port 53 above; any present
        // partial (including zero) mask must remain rejected.
        (!rule.destinationPortMask.has_value() ||
         rule.destinationPortMask ==
             (std::numeric_limits<std::uint16_t>::max)()) &&
        !rule.destination.has_value() && !rule.ipProtocol.has_value() &&
        !rule.gotoPriority.has_value();
}

[[nodiscard]] bool isHysteriaTunnelTable(
    const HysteriaPolicyRule& rule,
    const WireGuardAddressFamily family) noexcept
{
    const std::uint32_t priority = family == WireGuardAddressFamily::Ipv4
        ? 9002U
        : 9001U;
    return rule.family == family && rule.priority == priority &&
        rule.action == FR_ACT_TO_TBL && rule.flags == 0U &&
        rule.table > 255U && rule.destinationLength == 0U &&
        noHysteriaRuleSelectors(rule);
}

[[nodiscard]] bool isHysteriaTerminal(
    const HysteriaPolicyRule& rule,
    const WireGuardAddressFamily family) noexcept
{
    return rule.family == family && rule.priority == 9010U &&
        rule.action == FR_ACT_NOP && rule.flags == 0U &&
        rule.destinationLength == 0U && noHysteriaRuleSelectors(rule);
}

[[nodiscard]] std::optional<HysteriaPolicyRuleKind> classifyHysteriaRule(
    const HysteriaPolicyRule& rule) noexcept
{
    if (isHysteriaTunnelAddress(rule)) {
        return HysteriaPolicyRuleKind::Ipv4TunnelAddress;
    }
    if (isHysteriaIcmpBypass(rule, WireGuardAddressFamily::Ipv4)) {
        return HysteriaPolicyRuleKind::Ipv4IcmpBypass;
    }
    if (isHysteriaDnsMain(rule, WireGuardAddressFamily::Ipv4)) {
        return HysteriaPolicyRuleKind::Ipv4DnsMain;
    }
    if (isHysteriaTunnelTable(rule, WireGuardAddressFamily::Ipv4)) {
        return HysteriaPolicyRuleKind::Ipv4TunnelTable;
    }
    if (isHysteriaTerminal(rule, WireGuardAddressFamily::Ipv4)) {
        return HysteriaPolicyRuleKind::Ipv4Terminal;
    }
    if (isHysteriaIcmpBypass(rule, WireGuardAddressFamily::Ipv6)) {
        return HysteriaPolicyRuleKind::Ipv6IcmpBypass;
    }
    if (isHysteriaDnsMain(rule, WireGuardAddressFamily::Ipv6)) {
        return HysteriaPolicyRuleKind::Ipv6DnsMain;
    }
    if (isHysteriaTunnelTable(rule, WireGuardAddressFamily::Ipv6)) {
        return HysteriaPolicyRuleKind::Ipv6TunnelTable;
    }
    if (isHysteriaTerminal(rule, WireGuardAddressFamily::Ipv6)) {
        return HysteriaPolicyRuleKind::Ipv6Terminal;
    }
    return std::nullopt;
}

[[nodiscard]] bool removeRecordedRouting(const std::string& name, NetlinkDeadline deadline);
[[nodiscard]] bool removeOrdinaryRouting(const std::string& name, NetlinkDeadline deadline);

class LinuxRouteNetlinkApi final : public ILinuxRouteConfigurationApi {
public:
    [[nodiscard]] bool prepareLink(const LinuxWireGuardNetworkPlan& plan) override
    {
        if (!isValidLinuxWireGuardNetworkPlan(plan) || !interfaceOrdinal(plan.interfaceName)) return false;
        const auto link = findLinuxOwnedTunnelLink(plan.interfaceName);
        return link && mutateLink(link->index, plan.mtu) && observeLink(link->index, plan.mtu);
    }

    [[nodiscard]] bool apply(
        const LinuxWireGuardNetworkPlan& plan) override
    {
        if (!isValidLinuxWireGuardNetworkPlan(plan) ||
            !interfaceOrdinal(plan.interfaceName).has_value()) {
            return false;
        }
        const auto link = findLinuxOwnedTunnelLink(plan.interfaceName);
        if (!link || !canRecordRouting(plan.interfaceName) || !mutateLink(link->index, plan.mtu)) {
            return false;
        }
        const auto index = link->index;
        bool complete = true;
        for (const auto& address : plan.interfaceAddresses) {
            complete = complete && mutateAddress(*link, address);
        }
        for (const auto& route : plan.routes) {
            complete = complete && mutateRoute(
                plan.interfaceName, index, plan.routingTable, route);
        }
        complete = complete && addRules(plan);
        const bool linkObserved = complete && observeLink(index, plan.mtu);
        const bool addressesObserved =
            linkObserved && observeAddresses(*link, plan.interfaceAddresses);
        const bool routesObserved =
            addressesObserved && observeRoutes(index, plan);
        const bool rulesObserved =
            routesObserved && observeRules(plan);
        if (complete && linkObserved && addressesObserved &&
            routesObserved && rulesObserved) {
            return true;
        }
        std::fprintf(
            stderr,
            "Devour Linux route configuration failed: mutations=%d "
            "link=%d addresses=%d routes=%d rules=%d\n",
            complete ? 1 : 0,
            linkObserved ? 1 : 0,
            addressesObserved ? 1 : 0,
            routesObserved ? 1 : 0,
            rulesObserved ? 1 : 0);
        (void)remove(plan);
        return false;
    }

    [[nodiscard]] bool observe(
        const LinuxWireGuardNetworkPlan& plan) override
    {
        if (!isValidLinuxWireGuardNetworkPlan(plan) ||
            !interfaceOrdinal(plan.interfaceName).has_value()) {
            return false;
        }
        const auto link = findLinuxOwnedTunnelLink(plan.interfaceName);
        return link && observeLink(link->index, plan.mtu) &&
            observeAddresses(*link, plan.interfaceAddresses) && observeRoutes(link->index, plan) &&
            observeRules(plan);
    }

    [[nodiscard]] bool remove(const LinuxWireGuardNetworkPlan& plan) override
    {
        return isValidLinuxWireGuardNetworkPlan(plan) &&
            interfaceOrdinal(plan.interfaceName).has_value() &&
            removeOrdinaryRouting(plan.interfaceName,
                std::chrono::steady_clock::now() + std::chrono::seconds(5));
    }
};

using RoutingMessage = std::vector<std::uint8_t>;
using RoutingReceipts = std::vector<RoutingMessage>;
using RoutingNonce = std::array<std::uint8_t, 16>;

enum class RoutingRecordPhase : std::uint32_t { Intent = 1U, Finalized = 2U };

constexpr std::uint32_t LegacyRoutingRecordMagic = 0x44565232U;
constexpr std::uint32_t RoutingRecordMagic = 0x44565233U;
constexpr std::uint32_t EmptyRoutingLedger = 0x44564530U;
struct RoutingRecordHeader {
    std::uint32_t size;
    std::uint32_t magic;
    RoutingRecordPhase phase;
    RoutingNonce nonce;
};
static_assert(sizeof(RoutingRecordHeader) == 28U);

constexpr char ReceiptDirectory[] = "/run/devour-network-ownership";
constexpr std::size_t MaximumReceiptBytes = 128U * 1024U;
constexpr std::uint32_t HysteriaTable = 51804U;
constexpr std::uint32_t HysteriaPriority = 9000U;
constexpr std::uint32_t HysteriaPriorityLast = 9010U;

struct RoutingObject {
    std::uint16_t type{};
    std::uint8_t family{};
    std::uint8_t protocol{};
    std::uint32_t table{};
    std::uint32_t priority{};
    unsigned int index{};
    std::uint8_t prefixLength{};
    std::string destination;
    RoutingMessage original;
    RoutingMessage tuple;
    std::map<std::uint16_t, RoutingMessage> attributes;
    RoutingNonce nonce{};
    RoutingRecordPhase phase{RoutingRecordPhase::Finalized};
    bool writeAhead{};
};

[[nodiscard]] std::optional<RoutingObject> routingObject(const RoutingMessage& bytes)
{
    if (bytes.size() < NLMSG_LENGTH(sizeof(rtmsg))) return std::nullopt;
    const auto& header = *reinterpret_cast<const nlmsghdr*>(bytes.data());
    if (header.nlmsg_len != bytes.size() ||
        (header.nlmsg_type != RTM_NEWROUTE && header.nlmsg_type != RTM_NEWRULE)) return std::nullopt;
    const bool route = header.nlmsg_type == RTM_NEWROUTE;
    const auto* payload = bytes.data() + NLMSG_HDRLEN;
    const auto payloadSize = route ? sizeof(rtmsg) : sizeof(fib_rule_hdr);
    RoutingObject object;
    object.type = header.nlmsg_type;
    object.original = bytes;
    object.tuple.assign(payload, payload + payloadSize);
    if (route) {
        const auto& native = *reinterpret_cast<const rtmsg*>(payload);
        object.family = native.rtm_family;
        object.protocol = native.rtm_protocol;
        object.table = native.rtm_table;
        object.prefixLength = native.rtm_dst_len;
        auto normalized = native;
        // Carrier and offload state may change after engine retirement.
        // These kernel status bits are independent of the configured tuple.
        normalized.rtm_flags &= ~static_cast<unsigned int>(RTNH_F_DEAD | RTNH_F_LINKDOWN |
            RTM_F_OFFLOAD | RTM_F_TRAP | RTM_F_OFFLOAD_FAILED);
        std::memcpy(object.tuple.data(), &normalized, sizeof(normalized));
    } else {
        const auto& native = *reinterpret_cast<const fib_rule_hdr*>(payload);
        object.family = native.family;
        object.table = native.table;
        object.prefixLength = native.dst_len;
        auto normalized = native;
        // A rule switches this status bit when its GOTO target appears.
        normalized.flags &= ~static_cast<std::uint32_t>(FIB_RULE_UNRESOLVED);
        std::memcpy(object.tuple.data(), &normalized, sizeof(normalized));
    }
    // Preserve every selector, while ignoring the transport header, padding,
    // attribute ordering, and volatile route cache statistics.
    auto& attributes = object.attributes;
    if (!forEachAttribute(std::span(bytes).subspan(NLMSG_HDRLEN + payloadSize),
            [&](const std::uint16_t type, const auto value) {
        if (route && type == RTA_CACHEINFO) return true;
        if (!route && type == FRA_PAD && value.empty()) return true;
        if (!attributes.emplace(type, RoutingMessage(value.begin(), value.end())).second) return false;
        if (type == (route ? static_cast<unsigned>(RTA_TABLE) : static_cast<unsigned>(FRA_TABLE)))
            return readValue(value, object.table);
        if (route && type == RTA_OIF) return readValue(value, object.index);
        if (type == (route ? static_cast<unsigned>(RTA_PRIORITY) : static_cast<unsigned>(FRA_PRIORITY)))
            return readValue(value, object.priority);
        if (!route && type == FRA_PROTOCOL) return readValue(value, object.protocol);
        if (type == (route ? static_cast<unsigned>(RTA_DST) : static_cast<unsigned>(FRA_DST))) {
            const auto family = wireGuardFamily(object.family);
            if (!family || value.size() != familyBytes(*family)) return false;
            std::array<char, INET6_ADDRSTRLEN> address{};
            if (!inet_ntop(object.family, value.data(), address.data(), address.size())) return false;
            object.destination = address.data();
        }
        return true;
    })) return std::nullopt;
    for (const auto& [type, value] : attributes) {
        object.tuple.push_back(static_cast<std::uint8_t>(type >> 8U));
        object.tuple.push_back(static_cast<std::uint8_t>(type));
        object.tuple.push_back(static_cast<std::uint8_t>(value.size() >> 8U));
        object.tuple.push_back(static_cast<std::uint8_t>(value.size()));
        object.tuple.insert(object.tuple.end(), value.begin(), value.end());
    }
    return object;
}

[[nodiscard]] RoutingMessage encodeRoutingRecord(const std::span<const std::uint8_t> message,
    const RoutingNonce& nonce, const RoutingRecordPhase phase)
{
    const RoutingRecordHeader header{static_cast<std::uint32_t>(sizeof(RoutingRecordHeader) + message.size()),
        RoutingRecordMagic, phase, nonce};
    RoutingMessage bytes(header.size);
    std::memcpy(bytes.data(), &header, sizeof(header));
    std::ranges::copy(message, bytes.begin() + sizeof(header));
    return bytes;
}

[[nodiscard]] std::optional<RoutingObject> decodeRoutingRecord(const RoutingMessage& bytes)
{
    RoutingRecordHeader header{};
    if (bytes.size() >= sizeof(header)) std::memcpy(&header, bytes.data(), sizeof(header));
    if (header.magic != RoutingRecordMagic && header.magic != LegacyRoutingRecordMagic) {
        // Prior sealed retirement plans stored the kernel echo directly.
        return routingObject(bytes);
    }
    if (header.size != bytes.size() || header.nonce == RoutingNonce{} ||
        (header.phase != RoutingRecordPhase::Intent && header.phase != RoutingRecordPhase::Finalized)) {
        return std::nullopt;
    }
    auto object = routingObject({bytes.begin() + sizeof(header), bytes.end()});
    if (object) {
        object->nonce = header.nonce;
        object->phase = header.phase;
        object->writeAhead = header.magic == RoutingRecordMagic;
    }
    return object;
}

[[nodiscard]] bool matchesRoutingRecord(const RoutingObject& receipt, const RoutingObject& observed)
{
    if (receipt.type != observed.type || receipt.family != observed.family ||
        receipt.protocol != observed.protocol || receipt.table != observed.table) return false;
    if (receipt.phase == RoutingRecordPhase::Finalized) return receipt.tuple == observed.tuple;

    auto wanted = receipt.attributes;
    auto actual = observed.attributes;
    const auto table = static_cast<std::uint8_t>(receipt.table < 256U ? receipt.table :
        static_cast<std::uint32_t>(RT_TABLE_COMPAT));
    const auto addDefault = [&wanted]<typename T>(const std::uint16_t type, const T value) {
        const auto* bytes = reinterpret_cast<const std::uint8_t*>(&value);
        wanted.try_emplace(type, bytes, bytes + sizeof(value));
    };
    if (receipt.type == RTM_NEWROUTE) {
        rtmsg request{}, reply{};
        std::memcpy(&request, receipt.tuple.data(), sizeof(request));
        std::memcpy(&reply, observed.tuple.data(), sizeof(reply));
        request.rtm_table = table;
        if (request.rtm_family == AF_INET6) {
            // The kernel supplies the default IPv6 metric and preference.
            // IPv6 reject routes use the namespace's loopback device.
            addDefault(RTA_PRIORITY, std::uint32_t{IP6_RT_PRIO_USER});
            addDefault(RTA_PREF, std::uint8_t{0U});
            if (request.rtm_type == RTN_THROW) addDefault(RTA_OIF, std::uint32_t{1U});
        }
        return std::memcmp(&request, &reply, sizeof(request)) == 0 && wanted == actual;
    }

    fib_rule_hdr request{}, reply{};
    std::memcpy(&request, receipt.tuple.data(), sizeof(request));
    std::memcpy(&reply, observed.tuple.data(), sizeof(reply));
    request.table = table;
    addDefault(FRA_TABLE, receipt.table);
    addDefault(FRA_SUPPRESS_PREFIXLEN, (std::numeric_limits<std::uint32_t>::max)());
    if (const auto mark = wanted.find(FRA_FWMARK); mark != wanted.end() &&
        std::ranges::all_of(mark->second, [](auto byte) { return byte == 0U; })) wanted.erase(mark);
    if (wanted.contains(FRA_DPORT_RANGE)) {
        // Old kernels omit the implicit full port mask. New ones emit it.
        const auto mask = actual.find(FibRuleDestinationPortMaskAttribute);
        if (mask != actual.end() && mask->second == RoutingMessage{0xffU, 0xffU}) actual.erase(mask);
    }
    return std::memcmp(&request, &reply, sizeof(request)) == 0 && wanted == actual;
}

[[nodiscard]] bool validReceiptName(const std::string& name)
{
    return interfaceOrdinal(name).has_value() || name == Hysteria2TunnelInterfaceName;
}

[[nodiscard]] bool trustedReceiptEntry(int fd, bool directory)
{
    return linux_ownership_detail::trustedReceipt(fd, directory);
}

[[nodiscard]] std::optional<RoutingMessage> readRoutingFile(const int fd)
{
    struct stat info {};
    if (!trustedReceiptEntry(fd, false) || fstat(fd, &info) != 0 ||
        info.st_size <= 0 || static_cast<std::uint64_t>(info.st_size) > MaximumReceiptBytes) return std::nullopt;
    RoutingMessage bytes(static_cast<std::size_t>(info.st_size));
    for (std::size_t offset = 0; offset < bytes.size();) {
        const auto count = read(fd, bytes.data() + offset, bytes.size() - offset);
        if (count <= 0) return std::nullopt;
        offset += static_cast<std::size_t>(count);
    }
    return bytes;
}

[[nodiscard]] bool writeRoutingFile(const int fd, const std::span<const std::uint8_t> bytes)
{
    for (std::size_t offset = 0; offset < bytes.size();) {
        const auto count = write(fd, bytes.data() + offset, bytes.size() - offset);
        if (count <= 0) return false;
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

class RoutingReceiptStore {
public:
    RoutingReceiptStore()
        : directory_(open(ReceiptDirectory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC))
        , prefix_(linux_ownership_detail::receiptPrefix("routing-v2"))
        , lock_(!prefix_.empty() && trustedReceiptEntry(directory_.get(), true)
              ? openat(directory_.get(), (prefix_ + "lock").c_str(),
                    O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600)
              : -1)
        , ready_(trustedReceiptEntry(lock_.get(), false) && flock(lock_.get(), LOCK_EX | LOCK_NB) == 0)
    {
    }

    [[nodiscard]] std::optional<RoutingReceipts> load(const std::string& name) const
    {
        if (!validReceiptName(name)) return std::nullopt;
        if (!ready_) return std::nullopt;
        const auto entry = prefix_ + name;
        const OwnedSocket file(openat(directory_.get(), entry.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        const auto bytes = readRoutingFile(file.get());
        if (!bytes) return std::nullopt;
        std::uint32_t marker{};
        if (bytes->size() == sizeof(marker) && readValue(std::span(*bytes), marker) && marker == EmptyRoutingLedger)
            return RoutingReceipts{};
        RoutingReceipts receipts;
        std::span<const std::uint8_t> remaining(*bytes);
        while (!remaining.empty()) {
            std::uint32_t size = 0U;
            if (remaining.size() < sizeof(size)) return std::nullopt;
            std::memcpy(&size, remaining.data(), sizeof(size));
            if (size < sizeof(RoutingRecordHeader) || size > remaining.size()) return std::nullopt;
            const auto record = remaining.first(size);
            receipts.emplace_back(record.begin(), record.end());
            const auto object = decodeRoutingRecord(receipts.back());
            if (!object || object->nonce == RoutingNonce{} ||
                object->protocol != DevourRoutingProtocol) return std::nullopt;
            remaining = remaining.subspan(record.size());
        }
        return receipts;
    }

    [[nodiscard]] bool available() const noexcept { return ready_; }

    [[nodiscard]] bool missing(const std::string& name) const
    {
        struct stat info {};
        return ready_ && validReceiptName(name) &&
            fstatat(directory_.get(), (prefix_ + name).c_str(), &info, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
    }

    [[nodiscard]] bool present(const std::string& name) const
    {
        struct stat info {};
        return validReceiptName(name) &&
            fstatat(directory_.get(), (prefix_ + name).c_str(), &info, AT_SYMLINK_NOFOLLOW) == 0;
    }

    [[nodiscard]] bool save(const std::string& name, const RoutingReceipts& records) const
    {
        if (!validReceiptName(name)) return false;
        if (!ready_) return false;
        const auto entry = prefix_ + name;
        const auto temporary = prefix_ + "tmp";
        if (unlinkat(directory_.get(), temporary.c_str(), 0) != 0 && errno != ENOENT) return false;
        const OwnedSocket file(openat(directory_.get(), temporary.c_str(),
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600));
        if (!trustedReceiptEntry(file.get(), false)) return false;
        if (records.empty() && !writeRoutingFile(file.get(), std::span(
                reinterpret_cast<const std::uint8_t*>(&EmptyRoutingLedger), sizeof(EmptyRoutingLedger)))) return false;
        std::size_t total = 0U;
        for (const auto& record : records) {
            if (record.size() > MaximumReceiptBytes - total) return false;
            total += record.size();
            if (!writeRoutingFile(file.get(), record)) return false;
        }
        return fsync(file.get()) == 0 &&
            renameat(directory_.get(), temporary.c_str(), directory_.get(), entry.c_str()) == 0 &&
            fsync(directory_.get()) == 0;
    }

private:
    OwnedSocket directory_;
    std::string prefix_;
    OwnedSocket lock_;
    bool ready_;
};

class RoutingWriteAheadStore {
public:
    RoutingWriteAheadStore()
        : directory_(linux_ownership_detail::receiptDirectory())
        , prefix_(linux_ownership_detail::receiptPrefix("routing-wal-v1"))
        , lock_(!prefix_.empty() && trustedReceiptEntry(directory_.get(), true)
              ? openat(directory_.get(), (prefix_ + "lock").c_str(),
                    O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600)
              : -1)
        , ready_(trustedReceiptEntry(lock_.get(), false) && flock(lock_.get(), LOCK_EX | LOCK_NB) == 0)
    {
    }

    [[nodiscard]] bool available() const noexcept { return ready_; }

    [[nodiscard]] std::optional<RoutingReceipts> load(const std::string& name) const
    {
        if (!ready_ || !validReceiptName(name)) return std::nullopt;
        const auto entries = linux_ownership_detail::listReceipts(prefix_ + name + '-');
        if (!entries) return std::nullopt;
        RoutingReceipts records;
        for (const auto& entry : *entries) {
            const OwnedSocket file(openat(directory_.get(), entry.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
            auto bytes = readRoutingFile(file.get());
            const auto record = bytes ? decodeRoutingRecord(*bytes) : std::nullopt;
            if (!record || !record->writeAhead || record->phase != RoutingRecordPhase::Intent ||
                record->protocol != DevourRoutingProtocol || entry != entryName(name, record->nonce)) return std::nullopt;
            records.push_back(std::move(*bytes));
        }
        return records;
    }

    [[nodiscard]] bool record(const std::string& name, const RoutingNonce& nonce, const RoutingMessage& intent) const
    {
        if (!ready_ || !validReceiptName(name)) return false;
        const auto entry = entryName(name, nonce);
        const OwnedSocket file(openat(directory_.get(), entry.c_str(),
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600));
        if (!trustedReceiptEntry(file.get(), false)) return false;
        if (writeRoutingFile(file.get(), intent) && fsync(file.get()) == 0 && fsync(directory_.get()) == 0) return true;
        static_cast<void>(forget(name, nonce));
        return false;
    }

    [[nodiscard]] bool forget(const std::string& name, const RoutingNonce& nonce) const
    {
        return ready_ && validReceiptName(name) && linux_ownership_detail::forgetReceipt(entryName(name, nonce));
    }

private:
    [[nodiscard]] std::string entryName(const std::string& name, const RoutingNonce& nonce) const
    {
        std::string entry = prefix_ + name + '-';
        constexpr std::string_view hex = "0123456789abcdef";
        for (const auto byte : nonce) {
            entry.push_back(hex[byte >> 4U]);
            entry.push_back(hex[byte & 15U]);
        }
        return entry;
    }

    linux_ownership_detail::ReceiptDescriptor directory_;
    std::string prefix_;
    OwnedSocket lock_;
    bool ready_;
};

// The primary ledger supplies finalized echoes. The independent write-ahead
// record stays until retirement, so an unlinked or unusable ledger can supply
// no authority and a stale ledger cannot revive an already retired record.
[[nodiscard]] RoutingReceipts routingRecoveryRecords(
    const std::optional<RoutingReceipts>& ledger, const std::optional<RoutingReceipts>& intents)
{
    RoutingReceipts records;
    if (ledger) for (const auto& bytes : *ledger) {
        const auto record = decodeRoutingRecord(bytes);
        if (record && !record->writeAhead && record->nonce != RoutingNonce{}) records.push_back(bytes);
    }
    if (intents) for (const auto& intent : *intents) {
        const auto pending = decodeRoutingRecord(intent);
        if (!pending || !pending->writeAhead) continue;
        const auto finalized = ledger ? std::ranges::find_if(*ledger, [&](const auto& bytes) {
            const auto record = decodeRoutingRecord(bytes);
            return record && record->writeAhead && record->nonce == pending->nonce &&
                record->phase == RoutingRecordPhase::Finalized && matchesRoutingRecord(*pending, *record);
        }) : RoutingReceipts::const_iterator{};
        records.push_back(ledger && finalized != ledger->end() ? *finalized : intent);
    }
    return records;
}

[[nodiscard]] std::string addressReceiptPrefix(const LinuxOwnedLink& link)
{
    struct stat netns {};
    if (!link.owned() || stat("/proc/self/ns/net", &netns) != 0) return {};
    return "address-" + std::to_string(netns.st_ino) + '-' + std::to_string(link.index) + '-' +
        link.alias.substr(link.alias.size() - LinuxTunnelLinkNonceLength) + '-';
}

[[nodiscard]] std::string addressIntentPrefix(const std::string_view name)
{
    auto prefix = linux_ownership_detail::receiptPrefix("address-intent");
    if (!prefix.empty() && !name.empty()) prefix.append(name).append(1U, '-');
    return prefix;
}

constexpr std::uint32_t AddressMetricMarker = 0x80000000U;

[[nodiscard]] std::string addressReceipt(const LinuxOwnedLink& link, const ObservedLinkAddress& address)
{
    auto id = addressReceiptPrefix(link);
    if (id.empty() || address.peer || (address.metric & AddressMetricMarker) == 0U) return {};
    const auto& prefix = address.prefix;
    constexpr std::string_view hex = "0123456789abcdef";
    id += std::to_string(nativeFamily(prefix.address.family)) + '-' + std::to_string(prefix.prefixLength) + '-';
    for (const auto byte : addressBytes(prefix.address)) {
        id += hex[byte >> 4U];
        id += hex[byte & 15U];
    }
    return id + '-' + std::to_string(address.metric);
}

[[nodiscard]] std::optional<std::uint32_t> recordAddressIntent(const LinuxOwnedLink& link, const WireGuardIpPrefix& prefix)
{
    // IFA_RT_PRIORITY survives an address inventory in both families on
    // Linux 5.15. It marks the associated prefix route too. A high metric
    // prefers an independently configured route with the same prefix.
    std::uint32_t metric = 0U;
    if (!hasLinuxTunnelLinkReceipt(link) ||
        getrandom(&metric, sizeof(metric), GRND_NONBLOCK) != static_cast<ssize_t>(sizeof(metric))) return std::nullopt;
    metric |= AddressMetricMarker;
    const auto final = addressReceipt(link, {prefix, metric});
    const auto intent = addressIntentPrefix(link.name);
    if (final.empty() || intent.empty() || linux_ownership_detail::hasReceipt(final) ||
        !linux_ownership_detail::recordIntent(intent + final)) return std::nullopt;
    return metric;
}

[[nodiscard]] bool mutateAddress(const LinuxOwnedLink& link, const WireGuardIpPrefix& prefix)
{
    const auto metric = recordAddressIntent(link, prefix);
    if (!metric || findLinuxOwnedTunnelLink(link.name) != std::optional(link) ||
        !commitAddressWithMetric(link.index, prefix, *metric)) return false;
    const auto final = addressReceipt(link, {prefix, *metric});
    return linux_ownership_detail::finalizeReceipt(addressIntentPrefix(link.name) + final, final);
}

[[nodiscard]] bool hasAddressReceipt(const LinuxOwnedLink& link, const ObservedLinkAddress& address)
{
    const auto final = addressReceipt(link, address);
    const auto intent = addressIntentPrefix(link.name);
    return !final.empty() && ((!intent.empty() && linux_ownership_detail::hasReceipt(intent + final)) ||
        linux_ownership_detail::hasReceipt(final));
}

[[nodiscard]] bool canRecordRouting(const std::string& name)
{
    const RoutingReceiptStore store;
    const RoutingWriteAheadStore writeAhead;
    const auto ledger = store.load(name);
    const auto intents = writeAhead.load(name);
    return (ledger || store.missing(name)) && intents && routingRecoveryRecords(ledger, intents).empty();
}

[[nodiscard]] std::optional<std::vector<RoutingObject>> routingInventory(
    const std::uint16_t type, const NetlinkDeadline deadline)
{
    std::vector<RoutingObject> objects;
    for (const auto family : {AF_INET, AF_INET6}) {
        rtmsg route{};
        route.rtm_family = static_cast<std::uint8_t>(family);
        fib_rule_hdr rule{};
        rule.family = route.rtm_family;
        const auto result = type == RTM_NEWROUTE ? dump(RTM_GETROUTE, route, deadline)
                                               : dump(RTM_GETRULE, rule, deadline);
        if (!result.complete && family == AF_INET6 && result.error == EAFNOSUPPORT) continue;
        if (!result.complete) return std::nullopt;
        for (const auto& message : result.messages) {
            const auto object = routingObject(message);
            if (!object || object->type != type || object->family != route.rtm_family) return std::nullopt;
            if (type == RTM_NEWROUTE) {
                const auto& native = *reinterpret_cast<const rtmsg*>(message.data() + NLMSG_HDRLEN);
                if ((native.rtm_flags & RTM_F_CLONED) != 0U) continue;
            }
            objects.push_back(*object);
        }
    }
    return objects;
}

[[nodiscard]] bool deleteSelectorsOverlap(const RoutingObject& lhs, const RoutingObject& rhs)
{
    if (lhs.type != rhs.type || lhs.family != rhs.family || (lhs.protocol && lhs.protocol != rhs.protocol)) return false;
    // DELRULE treats absent selectors as wildcards. Reject any potential
    // same-protocol collision before sending the kernel a delete request.
    if (lhs.type == RTM_NEWRULE) {
        const auto& rule = *reinterpret_cast<const fib_rule_hdr*>(lhs.original.data() + NLMSG_HDRLEN);
        const auto& other = *reinterpret_cast<const fib_rule_hdr*>(rhs.original.data() + NLMSG_HDRLEN);
        if ((lhs.attributes.contains(FRA_PRIORITY) && lhs.priority != rhs.priority) ||
            (lhs.table && lhs.table != rhs.table) || (rule.action && rule.action != other.action) ||
            (rule.dst_len && (rule.dst_len != other.dst_len || lhs.destination != rhs.destination)) ||
            (rule.src_len && rule.src_len != other.src_len) || (rule.tos && rule.tos != other.tos)) return false;
        // fib_nl_delrule treats zero protocol, zero marks/ports, and absent
        // prefixes as wildcards. In particular, FRA_PROTOCOL=0 cannot compare
        // a legacy protocol-zero tuple atomically, even when sent explicitly.
        for (const auto selector : {FRA_SRC, FRA_IIFNAME, FRA_OIFNAME, FRA_FWMARK, FRA_FWMASK, FRA_TUN_ID,
                FRA_L3MDEV, FRA_IP_PROTO, FRA_SPORT_RANGE, FRA_DPORT_RANGE}) {
            const auto expected = lhs.attributes.find(selector);
            const auto actual = rhs.attributes.find(selector);
            if (expected != lhs.attributes.end() &&
                (selector == FRA_SRC ? rule.src_len != 0U :
                    std::ranges::any_of(expected->second, [](const auto byte) { return byte != 0U; })) &&
                (actual == rhs.attributes.end() || expected->second != actual->second)) return false;
        }
        return true;
    }
    return lhs.table == rhs.table && lhs.prefixLength == rhs.prefixLength && lhs.destination == rhs.destination &&
        (lhs.index == 0U || rhs.index == 0U || lhs.index == rhs.index);
}

enum class RoutingDeleteDecision { Absent, Exact, Ambiguous };

[[nodiscard]] RoutingDeleteDecision routingDeleteDecision(
    const RoutingObject& receipt, const std::vector<RoutingObject>& inventory)
{
    const auto exact = std::ranges::count_if(inventory, [&](const auto& object) {
        return matchesRoutingRecord(receipt, object);
    });
    if (receipt.phase == RoutingRecordPhase::Intent && exact == 0) return RoutingDeleteDecision::Absent;
    const auto selectors = std::ranges::count_if(inventory, [&](const auto& object) {
        return deleteSelectorsOverlap(receipt, object);
    });
    if (selectors == 0) return RoutingDeleteDecision::Absent;
    return exact == 1 && selectors == 1 ? RoutingDeleteDecision::Exact : RoutingDeleteDecision::Ambiguous;
}

[[nodiscard]] bool deleteRecordedRoutingObject(const RoutingObject& record, const NetlinkDeadline deadline)
{
    auto message = record.original;
    auto& header = *reinterpret_cast<nlmsghdr*>(message.data());
    const auto sequence = nextSequence();
    header.nlmsg_type = record.type == RTM_NEWROUTE ? RTM_DELROUTE : RTM_DELRULE;
    header.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    header.nlmsg_seq = sequence;
    header.nlmsg_pid = 0U;
    const auto payloadSize = record.type == RTM_NEWROUTE ? sizeof(rtmsg) : sizeof(fib_rule_hdr);
    std::memcpy(message.data() + NLMSG_HDRLEN, record.tuple.data(), payloadSize);
    return mutationSucceeded(exchange(message, sequence, false, NETLINK_ROUTE, deadline), true);
}

template <typename Commit>
[[nodiscard]] bool transactRoutingCreation(const std::string& name, const NetlinkMessage& message, Commit commit)
{
    RoutingNonce nonce{};
    if (getrandom(nonce.data(), nonce.size(), 0) != static_cast<ssize_t>(nonce.size()) ||
        nonce == RoutingNonce{}) return false;
    const auto intent = encodeRoutingRecord(message.bytes(), nonce, RoutingRecordPhase::Intent);
    const auto request = decodeRoutingRecord(intent);
    if (!request || request->protocol != DevourRoutingProtocol) return false;

    const RoutingReceiptStore store;
    const RoutingWriteAheadStore writeAhead;
    const auto ledger = store.load(name);
    const auto intents = writeAhead.load(name);
    if ((!ledger && !store.missing(name)) || !intents) return false;
    auto receipts = routingRecoveryRecords(ledger, intents);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    const auto before = routingInventory(request->type, deadline);
    // A pre-existing match cannot be attributed to this exclusive add.
    if (!before || std::ranges::any_of(*before, [&](const auto& observed) {
        return deleteSelectorsOverlap(*request, observed);
    })) return false;
    receipts.push_back(intent);
    if (!writeAhead.record(name, nonce, intent)) return false;
    if (!store.save(name, receipts)) {
        static_cast<void>(writeAhead.forget(name, nonce));
        return false;
    }

    const auto result = commit();
    if (result.error != 0) {
        // A negative kernel ACK rejects the add. A missing ACK or echo can
        // follow a successful commit, so it leaves the intent recoverable.
        receipts.pop_back();
        static_cast<void>(writeAhead.forget(name, nonce));
        static_cast<void>(store.save(name, receipts));
        return false;
    }
    if (!mutationSucceeded(result, false) || result.messages.size() != 1U) return false;
    const auto created = routingObject(result.messages.front());
    if (!created || !matchesRoutingRecord(*request, *created)) return false;
    receipts.back() = encodeRoutingRecord(result.messages.front(), nonce, RoutingRecordPhase::Finalized);
    return store.save(name, receipts);
}

[[nodiscard]] bool commitRoutingCreation(const std::string& name, const NetlinkMessage& message,
    const std::uint32_t sequence)
{
    return transactRoutingCreation(name, message, [&] { return exchange(message.bytes(), sequence, false); });
}

template <typename Inventory, typename Remove, typename Persist>
[[nodiscard]] bool retireRoutingReceipts(RoutingReceipts receipts, Inventory inventory, Remove remove,
    Persist persist)
{
    bool storageFailed = false;
    for (std::size_t i = receipts.size(); i > 0U;) {
        const auto receipt = decodeRoutingRecord(receipts[--i]);
        if (!receipt) continue;
        const auto current = inventory(receipt->type);
        if (!current) continue;
        const auto decision = routingDeleteDecision(*receipt, *current);
        if (decision == RoutingDeleteDecision::Ambiguous) continue;
        if (decision == RoutingDeleteDecision::Exact) {
            const auto observed = std::ranges::find_if(*current, [&](const auto& object) {
                return matchesRoutingRecord(*receipt, object);
            });
            if (!remove(*observed)) continue;
        }
        receipts.erase(receipts.begin() + static_cast<std::ptrdiff_t>(i));
        if (!persist(receipts, *receipt)) storageFailed = true;
    }
    if (storageFailed) std::fputs("Devour Linux routing receipt rewrite failed during retirement\n", stderr);
    return receipts.empty();
}

[[nodiscard]] std::string routingDebt(const RoutingObject& object, const std::string& name = {})
{
    const std::string family = object.family == AF_INET ? "ipv4" : "ipv6";
    if (object.type == RTM_NEWRULE)
        return "rule:" + family + ':' + std::to_string(object.priority) + ":table:" + std::to_string(object.table);
    const auto destination = object.destination.empty() ? "default" : object.destination;
    return "route:" + family + ':' + std::to_string(object.table) + ':' +
        (name.empty() ? "ifindex-" + std::to_string(object.index) : name) + ':' +
        destination + '/' + std::to_string(object.prefixLength);
}

[[nodiscard]] bool useDevourTable(std::uint32_t table)
{
    return table == LinuxWireGuardVpnAdapterConfiguration{}.routingTable ||
        table == LinuxAmneziaWireGuardRoutingTable || table == LinuxXrayRealityRoutingTable ||
        table == LinuxOpenVpnRoutingTable || table == HysteriaTable;
}

[[nodiscard]] bool useDevourPriority(const RoutingObject& object)
{
    if (object.priority >= HysteriaPriority && object.priority <= HysteriaPriorityLast) return true;
    if (object.priority < RulePriorityBase) return false;
    const auto ordinal = (object.priority - RulePriorityBase) / RulePriorityInterfaceStride;
    const auto within = (object.priority - RulePriorityBase) % RulePriorityInterfaceStride;
    const auto offset = object.family == AF_INET6 ? RulePriorityIpv6Offset : 0U;
    return ordinal <= 102U && within >= offset && within <= offset + RulePriorityMaximumRoutesPerFamily;
}

template <typename Inventory, typename Remove>
[[nodiscard]] std::vector<RoutingObject> applyRoutingRetirement(const LinuxRoutingRetirementPlan& plan,
    Inventory inventory, Remove remove, std::vector<std::string>& debt)
{
    std::vector<RoutingObject> retired;
    for (const auto type : {RTM_NEWRULE, RTM_NEWROUTE}) {
        for (const auto& record : plan.objects) {
            const auto receipt = decodeRoutingRecord(record);
            if (!receipt || receipt->nonce == RoutingNonce{} ||
                receipt->type != type || receipt->protocol != DevourRoutingProtocol) continue;
            const auto current = inventory(receipt->type);
            const auto decision = current ? routingDeleteDecision(*receipt, *current) : RoutingDeleteDecision::Ambiguous;
            if (decision == RoutingDeleteDecision::Exact) {
                const auto observed = std::ranges::find_if(*current, [&](const auto& object) {
                    return matchesRoutingRecord(*receipt, object);
                });
                if (remove(*observed)) {
                    retired.push_back(*receipt);
                    continue;
                }
            }
            if (decision == RoutingDeleteDecision::Absent) retired.push_back(*receipt);
            else debt.push_back("possible-diversion:" + routingDebt(*receipt));
        }
    }
    return retired;
}

template <typename Retire>
void applyRoutingLinkRetirement(const LinuxRoutingRetirementPlan& plan, Retire retire,
    std::vector<std::string>& debt, const std::function<bool(const LinuxOwnedLink&)>& verified = &LinuxOwnedLink::owned)
{
    for (const auto& link : plan.links) {
        if (!verified(link)) continue;
        bool retained = false;
        if (retire(link, &retained)) continue;
        debt.push_back((retained ? "preserved:link-dependencies:" : "link:retirement-unverified:") + link.name);
    }
}

[[nodiscard]] bool removeOrdinaryRouting(const std::string& name, const NetlinkDeadline deadline)
{
    const RoutingReceiptStore store;
    const RoutingWriteAheadStore writeAhead;
    const auto inventory = [&](const auto type) { return routingInventory(type, deadline); };
    const auto ledger = store.load(name);
    const auto intents = writeAhead.load(name);
    if (!ledger) std::fputs("Devour Linux routing ledger unavailable; using write-ahead intents\n", stderr);
    if (!intents) std::fputs("Devour Linux routing write-ahead store unavailable\n", stderr);
    auto records = routingRecoveryRecords(ledger, intents);
    const auto link = findLinuxOwnedTunnelLink(name, deadline);
    bool intentsRetired = true;
    const bool retired = retireRoutingReceipts(std::move(records), inventory,
        [&](const auto& observed) {
            if (link && observed.type == RTM_NEWROUTE && observed.index == link->index &&
                findLinuxOwnedTunnelLink(name, deadline) != link) return false;
            return deleteRecordedRoutingObject(observed, deadline);
        },
        [&](const auto& remaining, const auto& receipt) {
            if (receipt.writeAhead) intentsRetired = writeAhead.forget(name, receipt.nonce) && intentsRetired;
            return !store.available() || store.save(name, remaining);
        });
    if (!intents || !intentsRetired || !retired) return false;
    if (!ledger && store.available()) static_cast<void>(store.save(name, {}));
    return true;
}

struct HysteriaRule {
    WireGuardAddressFamily family;
    std::uint32_t priority;
    std::uint32_t table;
    std::uint8_t action = FR_ACT_TO_TBL;
    std::uint32_t flags = 0U;
    std::optional<WireGuardIpPrefix> destination{};
    std::optional<std::uint8_t> ipProtocol{};
    std::optional<std::uint32_t> target{};
    bool preferSpecificMain = false;
};

constexpr std::size_t HysteriaRuleCount = 9U;

[[nodiscard]] bool addHysteriaRule(const std::string& name, const HysteriaRule& spec)
{
    fib_rule_hdr rule{};
    rule.family = nativeFamily(spec.family);
    rule.action = spec.action;
    rule.flags = spec.flags;
    if (spec.destination) rule.dst_len = spec.destination->prefixLength;
    const auto sequence = nextSequence();
    NetlinkMessage message(RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ECHO, sequence, rule);
    bool encoded = message.appendValue(FRA_PROTOCOL, DevourRoutingProtocol) &&
        message.appendValue(FRA_PRIORITY, spec.priority);
    if (spec.table) encoded = encoded && message.appendValue(FRA_TABLE, spec.table);
    if (spec.destination) encoded = encoded && message.append(FRA_DST, addressBytes(spec.destination->address));
    if (spec.ipProtocol) encoded = encoded && message.appendValue(FRA_IP_PROTO, *spec.ipProtocol);
    if (spec.target) encoded = encoded && message.appendValue(FRA_GOTO, *spec.target);
    if (spec.preferSpecificMain) {
        encoded = encoded && message.appendValue(FRA_SUPPRESS_PREFIXLEN, std::uint32_t{0U}) &&
            message.appendValue(FRA_DPORT_RANGE, fib_rule_port_range{53U, 53U});
    }
    return encoded && commitRoutingCreation(name, message, sequence);
}

[[nodiscard]] std::vector<WireGuardIpPrefix> hysteriaExclusions(const LinuxUserspaceTunnelPlan& plan)
{
    const auto family = plan.endpoint.address.family;
    std::vector<WireGuardIpPrefix> result;
    // Both families fall through to the main RPDB for explicit exclusions.
    if (plan.excludeLan) {
        result = {
            {{WireGuardAddressFamily::Ipv4, {10U}}, 8U},
            {{WireGuardAddressFamily::Ipv4, {172U, 16U}}, 12U},
            {{WireGuardAddressFamily::Ipv4, {192U, 168U}}, 16U},
            {{WireGuardAddressFamily::Ipv4, {169U, 254U}}, 16U},
            {{WireGuardAddressFamily::Ipv6, {0xfcU}}, 7U},
            {{WireGuardAddressFamily::Ipv6, {0xfeU, 0x80U}}, 10U},
        };
    }
    result.push_back({plan.endpoint.address, static_cast<std::uint8_t>(familyBytes(family) * 8U)});
    return result;
}

[[nodiscard]] bool observeHysteriaReceipts(const LinuxUserspaceTunnelPlan& plan)
{
    const RoutingReceiptStore store;
    const auto receipts = store.load(plan.interfaceName);
    if (!receipts || receipts->size() != HysteriaRuleCount + 2U + hysteriaExclusions(plan).size()) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    const auto routes = routingInventory(RTM_NEWROUTE, deadline);
    const auto rules = routingInventory(RTM_NEWRULE, deadline);
    return routes && rules && std::ranges::all_of(*receipts, [&](const auto& bytes) {
        const auto receipt = decodeRoutingRecord(bytes);
        return receipt && receipt->phase == RoutingRecordPhase::Finalized &&
            routingDeleteDecision(*receipt, receipt->type == RTM_NEWROUTE ? *routes : *rules) ==
                RoutingDeleteDecision::Exact;
    });
}

class LinuxHysteria2RouteNetworkApi final : public ILinuxUserspaceNetworkApi {
public:
    [[nodiscard]] bool apply(const LinuxUserspaceTunnelPlan& plan) override
    {
        if (!isValidLinuxHysteria2NetworkPlan(plan)) return false;
        const auto link = findLinuxOwnedTunnelLink(plan.interfaceName);
        if (!link || !canRecordRouting(plan.interfaceName) || !observeLink(link->index, plan.mtu)) return false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        const auto rules = routingInventory(RTM_NEWRULE, deadline);
        const auto routes = routingInventory(RTM_NEWROUTE, deadline);
        if (!rules || !routes ||
            std::ranges::any_of(*rules, [](const auto& rule) {
                return rule.table == HysteriaTable ||
                    (rule.priority >= HysteriaPriority && rule.priority <= HysteriaPriorityLast);
            }) || std::ranges::any_of(*routes, [](const auto& route) { return route.table == HysteriaTable; })) {
            return false;
        }

        // The engine configures its addresses outside this netlink API. An
        // address found at an expected prefix supplies no creation receipt.
        constexpr auto ipv4 = WireGuardAddressFamily::Ipv4;
        constexpr auto ipv6 = WireGuardAddressFamily::Ipv6;
        for (const auto family : {ipv4, ipv6}) {
            if (!mutateRoute(plan.interfaceName, link->index, HysteriaTable, {{.family = family}, 0U})) return false;
        }
        for (const auto& prefix : hysteriaExclusions(plan)) {
            if (!mutateRoute(plan.interfaceName, 0U, HysteriaTable, prefix, true)) return false;
        }
        // Keep the prior sing-tun policy. ICMP and excluded destinations can
        // fall through to the underlay, and DNS follows the tunnel default.
        const std::array nativeRules{
            HysteriaRule{ipv4, 9010U, 0U, FR_ACT_NOP},
            HysteriaRule{ipv6, 9010U, 0U, FR_ACT_NOP},
            HysteriaRule{ipv4, 9000U, HysteriaTable, FR_ACT_TO_TBL, 0U,
                WireGuardIpPrefix{{ipv4, {100U, 100U, 100U, 100U}}, 30U}},
            HysteriaRule{.family = ipv4, .priority = 9001U, .table = 0U, .action = FR_ACT_GOTO,
                .ipProtocol = IPPROTO_ICMP, .target = 9010U},
            HysteriaRule{.family = ipv6, .priority = 9000U, .table = 0U, .action = FR_ACT_GOTO,
                .ipProtocol = IPPROTO_ICMPV6, .target = 9010U},
            HysteriaRule{.family = ipv4, .priority = 9002U, .table = RT_TABLE_MAIN, .flags = FIB_RULE_INVERT,
                .preferSpecificMain = true},
            HysteriaRule{.family = ipv6, .priority = 9001U, .table = RT_TABLE_MAIN, .flags = FIB_RULE_INVERT,
                .preferSpecificMain = true},
            HysteriaRule{ipv4, 9003U, HysteriaTable},
            HysteriaRule{ipv6, 9002U, HysteriaTable},
        };
        static_assert(nativeRules.size() == HysteriaRuleCount);
        return std::ranges::all_of(nativeRules, [&](const auto& spec) {
            return addHysteriaRule(plan.interfaceName, spec);
        }) && observeHysteriaReceipts(plan);
    }

    [[nodiscard]] bool observe(const LinuxUserspaceTunnelPlan& plan) override
    {
        return isValidLinuxHysteria2NetworkPlan(plan) && findLinuxOwnedTunnelLink(plan.interfaceName) &&
            observeHysteriaReceipts(plan);
    }

    [[nodiscard]] bool remove(const LinuxUserspaceTunnelPlan& plan) override
    {
        if (!isValidLinuxHysteria2NetworkPlan(plan)) return false;
        const bool routingRetired = removeOrdinaryRouting(plan.interfaceName,
            std::chrono::steady_clock::now() + std::chrono::seconds(5));
        // The pinned Linux plan assigns these addresses before the route API
        // runs. Retire them under the same nonce proof as the owned TUN.
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        const auto links = inspectLinuxTunnelLinks(deadline);
        if (!links) return false;
        const auto link = std::ranges::find(*links, plan.interfaceName, &LinuxOwnedLink::name);
        const bool addressesRetired = link == links->end() || !link->owned() ||
            retireLinuxOwnedLinkAddresses(*link, deadline, LinuxHysteria2TunnelAddresses);
        return routingRetired && addressesRetired;
    }
};

struct Nexthop {
    unsigned int index{};
    std::vector<std::uint32_t> group;
};

using Nexthops = std::map<std::uint32_t, Nexthop>;

[[nodiscard]] std::optional<Nexthops> routeNexthops(const NetlinkDeadline deadline)
{
    const auto result = dump(RTM_GETNEXTHOP, nhmsg{}, deadline);
    if (!result.complete) return std::nullopt;
    Nexthops nexthops;
    for (const auto& bytes : result.messages) {
        if (bytes.size() < NLMSG_LENGTH(sizeof(nhmsg)) ||
            reinterpret_cast<const nlmsghdr*>(bytes.data())->nlmsg_type != RTM_NEWNEXTHOP) return std::nullopt;
        std::uint32_t id = 0U;
        Nexthop hop;
        if (!forEachAttribute(std::span(bytes).subspan(NLMSG_LENGTH(sizeof(nhmsg))),
                [&](const std::uint16_t type, const auto value) {
            if (type == NHA_ID) return readValue(value, id);
            if (type == NHA_OIF) return readValue(value, hop.index);
            if (type == NHA_GROUP) {
                if (value.empty() || value.size() % sizeof(nexthop_grp) != 0U) return false;
                for (std::size_t i = 0; i < value.size(); i += sizeof(nexthop_grp)) {
                    nexthop_grp member{};
                    std::memcpy(&member, value.data() + i, sizeof(member));
                    hop.group.push_back(member.id);
                }
            }
            return true;
        }) || id == 0U || !nexthops.emplace(id, std::move(hop)).second) return std::nullopt;
    }
    return nexthops;
}

[[nodiscard]] bool nexthopIndependent(const Nexthops& nexthops, const std::uint32_t id,
    const unsigned int index, const unsigned int depth = 0U)
{
    const auto entry = nexthops.find(id);
    return depth < 4U && entry != nexthops.end() && entry->second.index != index &&
        std::ranges::all_of(entry->second.group, [&](const auto member) {
            return nexthopIndependent(nexthops, member, index, depth + 1U);
        });
}

[[nodiscard]] bool routeMayUseLink(const RoutingObject& route, const unsigned int index,
    const NetlinkDeadline deadline, std::optional<Nexthops>& nexthops)
{
    if (route.index == index) return true;
    bool independent = true;
    const auto attributes = std::span(route.original).subspan(NLMSG_LENGTH(sizeof(rtmsg)));
    return !forEachAttribute(attributes, [&](const std::uint16_t type, auto value) {
        if (type == RTA_NH_ID) {
            if (!nexthops) nexthops = routeNexthops(deadline);
            std::uint32_t id = 0U;
            if (!readValue(value, id) || !nexthops) return false;
            independent = independent && nexthopIndependent(*nexthops, id, index);
        }
        if (type != RTA_MULTIPATH) return true;
        while (!value.empty()) {
            rtnexthop hop{};
            if (value.size() < sizeof(hop)) return false;
            std::memcpy(&hop, value.data(), sizeof(hop));
            if (hop.rtnh_len < sizeof(hop) || aligned(hop.rtnh_len) > value.size()) return false;
            if (hop.rtnh_ifindex == static_cast<int>(index)) independent = false;
            value = value.subspan(aligned(hop.rtnh_len));
        }
        return true;
    }) || !independent;
}

} // namespace

std::optional<std::uint32_t> linuxNftGeneration(const NetlinkDeadline deadline)
{
    const auto sequence = nextSequence();
    const NetlinkMessage request((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_GETGEN,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ECHO, sequence, nfgenmsg{});
    const auto result = exchange(request.bytes(), sequence, false, NETLINK_NETFILTER, deadline);
    if (!result.complete || result.messages.size() != 1U) return std::nullopt;
    const auto& reply = result.messages.front();
    if (reply.size() < NLMSG_LENGTH(sizeof(nfgenmsg)) ||
        reinterpret_cast<const nlmsghdr*>(reply.data())->nlmsg_type !=
            ((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_NEWGEN)) return std::nullopt;
    std::uint32_t generation = 0;
    if (!forEachAttribute(std::span(reply).subspan(NLMSG_LENGTH(sizeof(nfgenmsg))),
            [&](const std::uint16_t type, const auto value) {
        return type != NFTA_GEN_ID || (generation == 0 && readValue(value, generation));
    }) || generation == 0) return std::nullopt;
    return ntohl(generation);
}

bool eraseLinuxNftHandles(const std::vector<std::uint64_t>& handles,
    const std::optional<std::uint32_t> generation, const NetlinkDeadline deadline)
{
    if (handles.empty()) return true;
    if (handles.size() > 107U || (generation && *generation == 0U)) return false;
    const nfgenmsg batch{.nfgen_family = AF_UNSPEC, .version = NFNETLINK_V0,
        .res_id = htons(NFNL_SUBSYS_NFTABLES)};
    NetlinkMessage begin(NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, nextSequence(), batch);
    if (generation && !begin.appendValue(NFNL_BATCH_GENID, htonl(*generation))) return false;
    RoutingMessage request(begin.bytes().begin(), begin.bytes().end());
    std::uint32_t sequence = 0;
    for (const auto& handle : handles) {
        if (!handle) return false;
        sequence = nextSequence();
        const bool last = &handle == &handles.back();
        NetlinkMessage erase((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_DELTABLE,
            last ? NLM_F_REQUEST | NLM_F_ACK : NLM_F_REQUEST, sequence,
            nfgenmsg{.nfgen_family = NFPROTO_INET, .version = NFNETLINK_V0, .res_id = 0});
        const auto wire = std::bit_cast<std::array<std::uint8_t, 8>>(handle);
        auto encoded = wire;
        if constexpr (std::endian::native == std::endian::little) std::ranges::reverse(encoded);
        if (!erase.append(NFTA_TABLE_HANDLE, encoded)) return false;
        request.insert(request.end(), erase.bytes().begin(), erase.bytes().end());
    }
    const NetlinkMessage end(NFNL_MSG_BATCH_END, NLM_F_REQUEST, nextSequence(), batch);
    request.insert(request.end(), end.bytes().begin(), end.bytes().end());
    const auto result = exchange(request, sequence, false, NETLINK_NETFILTER, deadline);
    return result.complete || (!generation && handles.size() == 1U && result.error == ENOENT);
}

bool eraseLinuxNftRetirement(const LinuxNftRetirementPlan& plan, const std::uint32_t generation,
    const NetlinkDeadline deadline)
{
    if (plan.empty() || !generation) return false;
    const nfgenmsg batch{.nfgen_family = AF_UNSPEC, .version = NFNETLINK_V0,
        .res_id = htons(NFNL_SUBSYS_NFTABLES)};
    NetlinkMessage begin(NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, nextSequence(), batch);
    if (!begin.appendValue(NFNL_BATCH_GENID, htonl(generation))) return false;
    RoutingMessage bytes(begin.bytes().begin(), begin.bytes().end());
    std::uint32_t sequence{};
    const auto erase = [&](const LinuxNftRetirementTable& table, const LinuxNftRetirementObject* rule) {
        const auto handle = rule ? rule->handle : table.handle;
        if (!handle) return false;
        auto encoded = std::bit_cast<std::array<std::uint8_t, 8>>(handle);
        if constexpr (std::endian::native == std::endian::little) std::ranges::reverse(encoded);
        sequence = nextSequence();
        NetlinkMessage message((NFNL_SUBSYS_NFTABLES << 8U) | (rule ? NFT_MSG_DELRULE : NFT_MSG_DELTABLE),
            NLM_F_REQUEST | NLM_F_ACK, sequence,
            nfgenmsg{.nfgen_family = NFPROTO_INET, .version = NFNETLINK_V0, .res_id = 0});
        const auto name = [&](const std::uint16_t attribute, const std::string& value) {
            return message.append(attribute, {reinterpret_cast<const std::uint8_t*>(value.c_str()), value.size() + 1U});
        };
        const bool valid = rule
            ? name(NFTA_RULE_TABLE, table.name) && name(NFTA_RULE_CHAIN, rule->chain) &&
                message.append(NFTA_RULE_HANDLE, encoded)
            : message.append(NFTA_TABLE_HANDLE, encoded);
        if (!valid) return false;
        bytes.insert(bytes.end(), message.bytes().begin(), message.bytes().end());
        return true;
    };
    for (const auto& table : plan) {
        if (table.whole) {
            if (!erase(table, nullptr)) return false;
        } else for (const auto& rule : table.objects) {
            if (!rule.rule || !erase(table, &rule)) return false;
        }
    }
    const NetlinkMessage end(NFNL_MSG_BATCH_END, NLM_F_REQUEST, nextSequence(), batch);
    bytes.insert(bytes.end(), end.bytes().begin(), end.bytes().end());
    return sequence && exchange(bytes, sequence, false, NETLINK_NETFILTER, deadline).complete;
}

namespace {

[[nodiscard]] std::string nftReceiptPrefix()
{
    return linux_ownership_detail::receiptPrefix("nft");
}

[[nodiscard]] std::string nftReceiptName(const std::uint64_t handle, const std::string_view name)
{
    const auto prefix = nftReceiptPrefix();
    if (prefix.empty() || handle == 0 ||
        (!isLinuxNetworkRestoreGuard(name) && name != LinuxNftablesJournalTable)) return {};
    return prefix + std::to_string(handle) + '-' + std::string(name);
}

[[nodiscard]] bool validNftIntentTable(std::string_view name)
{
    return isLinuxNetworkRestoreGuard(name) || name == LinuxNftablesJournalTable;
}

[[nodiscard]] bool validNftNonce(std::string_view nonce)
{
    return nonce.size() == 32U && std::ranges::all_of(nonce, [](char digit) {
        return (digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f');
    });
}

[[nodiscard]] std::string nftIntentEntry(const LinuxNftCreationIntent& intent, bool finalized)
{
    const auto nonce = intent.nonces.find("table");
    const auto prefix = nftReceiptPrefix();
    if (prefix.empty() || !validNftIntentTable(intent.table) || nonce == intent.nonces.end() ||
        !validNftNonce(nonce->second)) return {};
    return prefix + (finalized ? "live-" : "intent-") + nonce->second + '-' + intent.table;
}

[[nodiscard]] std::optional<std::vector<LinuxNftCreationIntent>> readNftCreationIntents()
{
    std::vector<LinuxNftCreationIntent> records;
    const auto prefix = nftReceiptPrefix();
    const auto directory = linux_ownership_detail::receiptDirectory();
    if (prefix.empty() || !linux_ownership_detail::trustedReceipt(directory.get(), true)) return std::nullopt;
    const int duplicate = fcntl(directory.get(), F_DUPFD_CLOEXEC, 0);
    if (duplicate < 0) return std::nullopt;
    std::unique_ptr<DIR, decltype([](DIR* dir) { closedir(dir); })> entries(fdopendir(duplicate));
    if (!entries) {
        close(duplicate);
        return std::nullopt;
    }
    for (;;) {
        errno = 0;
        const auto* entry = readdir(entries.get());
        if (!entry) return errno == 0 ? std::optional(std::move(records)) : std::nullopt;
        const std::string_view name(entry->d_name);
        if (!name.starts_with(prefix + "intent-") && !name.starts_with(prefix + "live-")) continue;
        const OwnedSocket file(openat(directory.get(), entry->d_name, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW));
        std::array<char, 4096> buffer{};
        if (!trustedReceiptEntry(file.get(), false)) return std::nullopt;
        const auto size = read(file.get(), buffer.data(), buffer.size());
        if (size <= 0 || static_cast<std::size_t>(size) == buffer.size()) return std::nullopt;
        try {
            const auto saved = LinuxNftJson::parse(buffer.data(), buffer.data() + size);
            LinuxNftCreationIntent intent{saved.at("table").get<std::string>(),
                saved.at("signature").get<std::string>(), saved.at("nonces").get<decltype(LinuxNftCreationIntent::nonces)>(),
                name.starts_with(prefix + "live-")};
            if (nftIntentEntry(intent, intent.finalized) != name || intent.signature.empty() ||
                !std::ranges::all_of(intent.nonces, [](const auto& item) { return validNftNonce(item.second); }))
                return std::nullopt;
            records.push_back(std::move(intent));
        } catch (...) { return std::nullopt; }
    }
}

void forgetNftCreationIntent(const LinuxNftCreationIntent& intent)
{
    static_cast<void>(linux_ownership_detail::forgetReceipt(nftIntentEntry(intent, intent.finalized)));
}

} // namespace

LinuxNftOwnershipLock::LinuxNftOwnershipLock(const NetlinkDeadline waitUntil) : fd_(-1)
{
    const auto directory = linux_ownership_detail::receiptDirectory();
    const auto prefix = nftReceiptPrefix();
    if (prefix.empty() || !linux_ownership_detail::trustedReceipt(directory.get(), true)) return;
    const auto name = prefix + "lock";
    constexpr auto flags = O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    int fd = openat(directory.get(), name.c_str(), O_RDONLY | flags);
    if (fd < 0 && errno == ENOENT) fd = openat(directory.get(), name.c_str(), O_CREAT | O_RDWR | flags, 0600);
    if (trustedReceiptEntry(fd, false)) {
        do {
            if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
                fd_ = fd;
                return;
            }
            if (errno != EWOULDBLOCK || std::chrono::steady_clock::now() >= waitUntil) break;
            std::this_thread::sleep_until((std::min)(waitUntil, std::chrono::steady_clock::now() +
                std::chrono::milliseconds(10)));
        } while (std::chrono::steady_clock::now() < waitUntil);
    }
    if (fd >= 0) close(fd);
}

LinuxNftOwnershipLock::~LinuxNftOwnershipLock()
{
    if (fd_ >= 0) close(fd_);
}

std::optional<LinuxNftCreationIntent> makeLinuxNftCreationIntent(std::string table, std::string signature,
    std::initializer_list<std::string_view> roles)
{
    LinuxNftCreationIntent intent{std::move(table), std::move(signature), {}, false};
    if (!validNftIntentTable(intent.table) || intent.signature.empty()) return std::nullopt;
    for (const auto role : roles) {
        std::array<std::uint8_t, 16> random{};
        if (getrandom(random.data(), random.size(), GRND_NONBLOCK) != static_cast<ssize_t>(random.size()))
            return std::nullopt;
        std::string nonce;
        constexpr std::string_view hex = "0123456789abcdef";
        for (const auto byte : random) {
            nonce.push_back(hex[byte >> 4U]);
            nonce.push_back(hex[byte & 0x0fU]);
        }
        if (!intent.nonces.emplace(role, std::move(nonce)).second) return std::nullopt;
    }
    return intent.nonces.contains("table") ? std::optional(std::move(intent)) : std::nullopt;
}

bool recordLinuxNftCreationIntent(const LinuxNftCreationIntent& intent)
{
    const auto entry = nftIntentEntry(intent, false);
    const auto directory = linux_ownership_detail::receiptDirectory();
    if (entry.empty() || !linux_ownership_detail::trustedReceipt(directory.get(), true)) return false;
    const auto payload = LinuxNftJson{{"table", intent.table}, {"signature", intent.signature}, {"nonces", intent.nonces}}.dump();
    const auto temporary = ".tmp-" + entry;
    const OwnedSocket file(openat(directory.get(), temporary.c_str(),
        O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600));
    if (!trustedReceiptEntry(file.get(), false)) return false;
    struct stat existing {};
    const bool published = write(file.get(), payload.data(), payload.size()) == static_cast<ssize_t>(payload.size()) &&
        fsync(file.get()) == 0 && fstatat(directory.get(), entry.c_str(), &existing, AT_SYMLINK_NOFOLLOW) < 0 &&
        errno == ENOENT && renameat(directory.get(), temporary.c_str(), directory.get(), entry.c_str()) == 0;
    if (!published) static_cast<void>(unlinkat(directory.get(), temporary.c_str(), 0));
    return published && fsync(directory.get()) == 0;
}

bool finalizeLinuxNftCreationIntent(const LinuxNftCreationIntent& intent)
{
    return linux_ownership_detail::finalizeReceipt(nftIntentEntry(intent, false), nftIntentEntry(intent, true));
}

bool recordLinuxNftGuardHandle(const std::uint64_t handle, const std::string_view name)
{
    const auto entry = nftReceiptName(handle, name);
    const OwnedSocket directory(open(ReceiptDirectory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (entry.empty() || !directory || !trustedReceiptEntry(directory.get(), true)) return false;
    const OwnedSocket file(openat(directory.get(), entry.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
    return static_cast<bool>(file);
}

std::vector<LinuxNftTableIdentity> readLinuxNftGuardHandles()
{
    std::vector<LinuxNftTableIdentity> records;
    const auto prefix = nftReceiptPrefix();
    if (prefix.empty()) return records;
    std::unique_ptr<DIR, decltype([](DIR* dir) { closedir(dir); })> directory(opendir(ReceiptDirectory));
    if (!directory || !trustedReceiptEntry(dirfd(directory.get()), true)) return records;
    while (const auto* entry = readdir(directory.get())) {
        auto tail = std::string_view(entry->d_name);
        if (!tail.starts_with(prefix)) continue;
        tail.remove_prefix(prefix.size());
        const auto end = tail.find('-');
        if (end == std::string_view::npos) continue;
        const auto name = tail.substr(end + 1U);
        if (!isLinuxNetworkRestoreGuard(name) && name != LinuxNftablesJournalTable) continue;
        std::uint64_t handle = 0;
        const auto parsed = std::from_chars(tail.data(), tail.data() + end, handle);
        if (parsed.ec != std::errc{} || parsed.ptr != tail.data() + end || handle == 0) continue;
        const OwnedSocket file(openat(dirfd(directory.get()), entry->d_name, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW));
        if (file && trustedReceiptEntry(file.get(), false))
            records.push_back({std::string(tail.substr(end + 1U)), handle, LinuxNftTableProvenance::RecordedDevour, {}});
    }
    return records;
}

void forgetLinuxNftGuardHandle(const std::uint64_t handle, const std::string_view name)
{
    const auto entry = nftReceiptName(handle, name);
    const OwnedSocket directory(open(ReceiptDirectory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (!entry.empty() && directory && trustedReceiptEntry(directory.get(), true))
        static_cast<void>(unlinkat(directory.get(), entry.c_str(), 0));
}

std::shared_ptr<ILinuxRouteConfigurationApi>
makeLinuxRouteNetlinkApi()
{
    return std::make_shared<LinuxRouteNetlinkApi>();
}

std::shared_ptr<ILinuxUserspaceNetworkApi>
makeLinuxHysteria2RouteNetworkApi()
{
    return std::make_shared<LinuxHysteria2RouteNetworkApi>();
}

namespace {

constexpr nfgenmsg NftInet{.nfgen_family = NFPROTO_INET, .version = NFNETLINK_V0, .res_id = 0};
const nfgenmsg NftBatch{.nfgen_family = AF_UNSPEC, .version = NFNETLINK_V0,
    .res_id = htons(NFNL_SUBSYS_NFTABLES)};

[[nodiscard]] bool nftText(NetlinkMessage& message, const std::uint16_t type, const std::string& value)
{
    return message.append(type, {reinterpret_cast<const std::uint8_t*>(value.c_str()), value.size() + 1U});
}

[[nodiscard]] bool nftNumber(NetlinkMessage& message, const std::uint16_t type, const std::uint32_t value)
{
    return message.appendValue(type, htonl(value));
}

template <typename Encode>
[[nodiscard]] bool nftNested(NetlinkMessage& message, const std::uint16_t type, Encode encode)
{
    NetlinkMessage nested(0U, 0U, 0U, NftInet);
    return encode(nested) && message.append(type | NLA_F_NESTED,
        nested.bytes().subspan(NLMSG_LENGTH(sizeof(nfgenmsg))));
}

[[nodiscard]] std::array<std::uint8_t, 8> nftHandleBytes(const std::uint64_t handle)
{
    auto wire = std::bit_cast<std::array<std::uint8_t, 8>>(handle);
    if constexpr (std::endian::native == std::endian::little) std::ranges::reverse(wire);
    return wire;
}

[[nodiscard]] bool nftComment(NetlinkMessage& message, const std::uint16_t type, const std::string& comment)
{
    if (comment.size() >= 254U) return false;
    RoutingMessage data{0U, static_cast<std::uint8_t>(comment.size() + 1U)}; // libnftnl comment TLV
    data.insert(data.end(), comment.begin(), comment.end());
    data.push_back(0U);
    return message.append(type, data);
}

template <typename Encode>
[[nodiscard]] bool nftExpression(NetlinkMessage& list, const char* name, Encode encode)
{
    return nftNested(list, NFTA_LIST_ELEM, [&](auto& element) {
        return nftText(element, NFTA_EXPR_NAME, name) && nftNested(element, NFTA_EXPR_DATA, encode);
    });
}

[[nodiscard]] bool nftMeta(NetlinkMessage& list, const std::uint32_t key)
{
    return nftExpression(list, "meta", [&](auto& expression) {
        return nftNumber(expression, NFTA_META_KEY, key) && nftNumber(expression, NFTA_META_DREG, NFT_REG_1);
    });
}

[[nodiscard]] bool nftCompare(NetlinkMessage& list, const std::span<const std::uint8_t> value)
{
    return nftExpression(list, "cmp", [&](auto& expression) {
        return nftNumber(expression, NFTA_CMP_SREG, NFT_REG_1) && nftNumber(expression, NFTA_CMP_OP, NFT_CMP_EQ) &&
            nftNested(expression, NFTA_CMP_DATA, [&](auto& data) { return data.append(NFTA_DATA_VALUE, value); });
    });
}

[[nodiscard]] bool nftPayload(NetlinkMessage& list, const std::uint32_t base,
    const std::uint32_t offset, const std::uint32_t length)
{
    return nftExpression(list, "payload", [&](auto& expression) {
        return nftNumber(expression, NFTA_PAYLOAD_BASE, base) && nftNumber(expression, NFTA_PAYLOAD_OFFSET, offset) &&
            nftNumber(expression, NFTA_PAYLOAD_LEN, length) && nftNumber(expression, NFTA_PAYLOAD_DREG, NFT_REG_1);
    });
}

[[nodiscard]] bool nftAccept(NetlinkMessage& list)
{
    return nftExpression(list, "immediate", [](auto& immediate) {
        return nftNumber(immediate, NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT) &&
            nftNested(immediate, NFTA_IMMEDIATE_DATA, [](auto& data) {
                return nftNested(data, NFTA_DATA_VERDICT, [](auto& verdict) {
                    return nftNumber(verdict, NFTA_VERDICT_CODE, NF_ACCEPT);
                });
            });
    });
}

[[nodiscard]] bool nftGuardReject(NetlinkMessage& list)
{
    return nftExpression(list, "reject", [](auto& expression) {
        const std::uint8_t code = NFT_REJECT_ICMPX_PORT_UNREACH;
        return nftNumber(expression, NFTA_REJECT_TYPE, NFT_REJECT_ICMPX_UNREACH) &&
            expression.appendValue(NFTA_REJECT_ICMP_CODE, code);
    });
}

struct NftGuardBatch {
    RoutingMessage bytes;
    std::uint32_t tableSequence{};
    std::uint32_t rejectSequence{};
    std::vector<std::uint32_t> creationEchoes;
};

[[nodiscard]] std::optional<NftGuardBatch> buildNftGuardBatch(const LinuxNftGuardSpec& spec,
    const std::vector<std::uint64_t>& retire, const std::uint32_t generation,
    const LinuxNftCreationIntent* intent = nullptr)
{
    if (!generation || !isLinuxNetworkRestoreGuard(spec.table) ||
        expectedLinuxTunnelLinkKind(spec.interfaceName).empty() || !spec.endpoint.port) return std::nullopt;
    NftGuardBatch batch;
    const auto append = [&](const NetlinkMessage& message) {
        batch.bytes.insert(batch.bytes.end(), message.bytes().begin(), message.bytes().end());
    };
    const auto comment = [&](const std::string& role, const std::string& base) {
        return intent ? intent->comment(role, base) : base;
    };
    NetlinkMessage begin(NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, nextSequence(), NftBatch);
    if (!nftNumber(begin, NFNL_BATCH_GENID, generation)) return std::nullopt;
    append(begin);
    for (const auto handle : retire) {
        NetlinkMessage erase((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_DELTABLE, NLM_F_REQUEST, nextSequence(), NftInet);
        if (!handle || !erase.append(NFTA_TABLE_HANDLE, nftHandleBytes(handle))) return std::nullopt;
        append(erase);
    }
    constexpr auto create = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL;
    batch.tableSequence = nextSequence();
    batch.creationEchoes.push_back(batch.tableSequence);
    NetlinkMessage table((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_NEWTABLE, create | NLM_F_ECHO,
        batch.tableSequence, NftInet);
    if (!nftText(table, NFTA_TABLE_NAME, spec.table) ||
        !nftComment(table, NFTA_TABLE_USERDATA, comment("table", spec.marker)))
        return std::nullopt;
    append(table);

    const auto chainSequence = nextSequence();
    batch.creationEchoes.push_back(chainSequence);
    NetlinkMessage chain((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_NEWCHAIN, create | NLM_F_ECHO, chainSequence, NftInet);
    if (!nftText(chain, NFTA_CHAIN_TABLE, spec.table) || !nftText(chain, NFTA_CHAIN_NAME, "output") ||
        !nftText(chain, NFTA_CHAIN_TYPE, "filter") || !nftNumber(chain, NFTA_CHAIN_POLICY, NF_ACCEPT) ||
        !nftComment(chain, NFTA_CHAIN_USERDATA, comment("output", spec.rulePrefix + "output")) ||
        !nftNested(chain, NFTA_CHAIN_HOOK, [&](auto& hook) {
            return nftNumber(hook, NFTA_HOOK_HOOKNUM, NF_INET_LOCAL_OUT) &&
                nftNumber(hook, NFTA_HOOK_PRIORITY, static_cast<std::uint32_t>(spec.priority));
        })) return std::nullopt;
    append(chain);

    const auto rule = [&](const std::string& role, const bool blocking, auto encode) {
        const auto sequence = nextSequence();
        const auto flags = static_cast<std::uint16_t>(NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND | NLM_F_ECHO |
            (blocking ? NLM_F_ACK : 0));
        batch.creationEchoes.push_back(sequence);
        NetlinkMessage message((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_NEWRULE, flags, sequence, NftInet);
        if (!nftText(message, NFTA_RULE_TABLE, spec.table) || !nftText(message, NFTA_RULE_CHAIN, "output") ||
            !nftComment(message, NFTA_RULE_USERDATA, comment(role, spec.rulePrefix + role)) ||
            !nftNested(message, NFTA_RULE_EXPRESSIONS, encode)) return false;
        append(message);
        if (blocking) batch.rejectSequence = sequence;
        return true;
    };
    const auto via = [&](const auto& device, const char* comment) {
        return rule(comment, false, [&](auto& list) {
            return nftMeta(list, NFT_META_OIFNAME) && nftCompare(list,
                {reinterpret_cast<const std::uint8_t*>(device.c_str()), device.size() + 1U}) && nftAccept(list);
        });
    };
    const bool ipv4 = spec.endpoint.address.family == WireGuardAddressFamily::Ipv4;
    const std::uint8_t family = ipv4 ? NFPROTO_IPV4 : NFPROTO_IPV6;
    const std::uint8_t transport = spec.udp ? IPPROTO_UDP : IPPROTO_TCP;
    const auto port = std::bit_cast<std::array<std::uint8_t, 2>>(htons(spec.endpoint.port));
    if (!via(std::string("lo"), "loopback") || !via(spec.interfaceName, "tunnel") ||
        !rule("endpoint", false, [&](auto& list) {
            return nftMeta(list, NFT_META_NFPROTO) && nftCompare(list, {&family, 1U}) &&
                nftPayload(list, NFT_PAYLOAD_NETWORK_HEADER, ipv4 ? 16U : 24U, ipv4 ? 4U : 16U) &&
                nftCompare(list, addressBytes(spec.endpoint.address)) &&
                nftMeta(list, NFT_META_L4PROTO) && nftCompare(list, {&transport, 1U}) &&
                nftPayload(list, NFT_PAYLOAD_TRANSPORT_HEADER, 2U, 2U) && nftCompare(list, port) && nftAccept(list);
        })) return std::nullopt;
    if (spec.mark && !rule(spec.markComment, false, [&](auto& list) {
        const auto mark = std::bit_cast<std::array<std::uint8_t, 4>>(spec.mark);
        return nftMeta(list, NFT_META_MARK) && nftCompare(list, mark) && nftAccept(list);
    })) return std::nullopt;
    if (!rule("fail-closed", true, nftGuardReject)) return std::nullopt;
    append(NetlinkMessage(NFNL_MSG_BATCH_END, NLM_F_REQUEST, nextSequence(), NftBatch));
    return batch;
}

struct RecordedNftRule {
    std::uint64_t handle{};
    RoutingMessage expression;
    RoutingMessage comment;

    bool operator==(const RecordedNftRule&) const = default;
};

[[nodiscard]] std::uint64_t nftReadHandle(const std::span<const std::uint8_t> bytes)
{
    if (bytes.size() != 8U) return 0U;
    std::uint64_t value{};
    for (const auto byte : bytes) value = (value << 8U) | byte;
    return value;
}

[[nodiscard]] std::optional<RecordedNftRule> readNftBlocker(const RoutingMessage& bytes)
{
    constexpr auto start = NLMSG_LENGTH(sizeof(nfgenmsg));
    if (bytes.size() < start ||
        reinterpret_cast<const nlmsghdr*>(bytes.data())->nlmsg_type != ((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_NEWRULE))
        return std::nullopt;
    RecordedNftRule rule;
    if (!forEachAttribute(std::span(bytes).subspan(start), [&](auto type, auto value) {
        if (type == NFTA_RULE_HANDLE) rule.handle = nftReadHandle(value);
        if (type == NFTA_RULE_EXPRESSIONS) rule.expression.assign(value.begin(), value.end());
        if (type == NFTA_RULE_USERDATA) rule.comment.assign(value.begin(), value.end());
        return true;
    }) || !rule.handle || rule.expression.empty() || rule.comment.empty()) return std::nullopt;
    return rule;
}

[[nodiscard]] std::uint64_t readNftTableHandle(const RoutingMessage& bytes)
{
    constexpr auto start = NLMSG_LENGTH(sizeof(nfgenmsg));
    if (bytes.size() < start ||
        reinterpret_cast<const nlmsghdr*>(bytes.data())->nlmsg_type != ((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_NEWTABLE))
        return 0U;
    std::uint64_t handle{};
    if (!forEachAttribute(std::span(bytes).subspan(start), [&](auto type, auto value) {
        if (type == NFTA_TABLE_HANDLE) handle = nftReadHandle(value);
        return true;
    })) return 0U;
    return handle;
}

[[nodiscard]] bool saveNftChildren(const std::uint64_t handle, const std::string& table, const RoutingMessage& message)
{
    const auto entry = nftReceiptName(handle, table);
    const OwnedSocket directory(open(ReceiptDirectory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (entry.empty() || !trustedReceiptEntry(directory.get(), true)) return false;
    const OwnedSocket file(openat(directory.get(), entry.c_str(),
        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (!trustedReceiptEntry(file.get(), false)) return false;
    if (write(file.get(), message.data(), message.size()) == static_cast<ssize_t>(message.size()) &&
        fsync(file.get()) == 0 && fsync(directory.get()) == 0) return true;
    static_cast<void>(unlinkat(directory.get(), entry.c_str(), 0));
    return false;
}

[[nodiscard]] std::optional<RoutingMessage> loadNftChildren(const std::uint64_t handle, const std::string& table)
{
    const auto entry = nftReceiptName(handle, table);
    const OwnedSocket directory(open(ReceiptDirectory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (entry.empty() || !trustedReceiptEntry(directory.get(), true)) return std::nullopt;
    const OwnedSocket file(openat(directory.get(), entry.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW));
    if (!trustedReceiptEntry(file.get(), false)) return std::nullopt;
    RoutingMessage bytes(8192U);
    const auto size = read(file.get(), bytes.data(), bytes.size());
    if (size <= 0 || static_cast<std::size_t>(size) >= bytes.size()) return std::nullopt;
    bytes.resize(static_cast<std::size_t>(size));
    return bytes;
}

[[nodiscard]] std::optional<RoutingReceipts> splitNftCreation(const RoutingMessage& bytes)
{
    RoutingReceipts messages;
    auto remaining = std::span(bytes);
    while (!remaining.empty()) {
        nlmsghdr header{};
        if (remaining.size() < sizeof(header)) return std::nullopt;
        std::memcpy(&header, remaining.data(), sizeof(header));
        if (header.nlmsg_len < NLMSG_LENGTH(sizeof(nfgenmsg)) || header.nlmsg_len > remaining.size())
            return std::nullopt;
        const auto message = remaining.first(header.nlmsg_len);
        messages.emplace_back(message.begin(), message.end());
        remaining = remaining.subspan(message.size());
    }
    return messages;
}

[[nodiscard]] bool nftRuleIsBlocker(const RecordedNftRule& rule)
{
    if (rule.comment.size() < 3U || rule.comment[0] != 0U || rule.comment.back() != 0U ||
        rule.comment[1] != rule.comment.size() - 2U) return false;
    const std::string_view comment(reinterpret_cast<const char*>(rule.comment.data() + 2), rule.comment.size() - 3U);
    return linuxNftUnmarkedComment(comment).ends_with(":fail-closed");
}

[[nodiscard]] std::optional<RecordedNftRule> loadNftBlocker(const LinuxNftTableIdentity& table)
{
    const auto bytes = loadNftChildren(table.handle, table.name);
    const auto children = bytes ? splitNftCreation(*bytes) : std::nullopt;
    if (!children) return std::nullopt;
    for (const auto& message : *children) {
        const auto rule = readNftBlocker(message);
        if (rule && nftRuleIsBlocker(*rule)) return rule;
    }
    return std::nullopt;
}

using NftChainShape = std::map<std::uint16_t, RoutingMessage>;

[[nodiscard]] std::optional<NftChainShape> nftChainShape(const RoutingMessage& bytes)
{
    constexpr auto start = NLMSG_LENGTH(sizeof(nfgenmsg));
    if (bytes.size() < start ||
        reinterpret_cast<const nlmsghdr*>(bytes.data())->nlmsg_type != ((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_NEWCHAIN))
        return std::nullopt;
    NftChainShape attributes;
    if (!forEachAttribute(std::span(bytes).subspan(start), [&](auto type, auto value) {
        if (type == NFTA_CHAIN_USE || type == NFTA_CHAIN_COUNTERS) return true;
        return attributes.emplace(type, RoutingMessage(value.begin(), value.end())).second;
    })) return std::nullopt;
    return attributes;
}

template <typename Fill>
[[nodiscard]] NetlinkExchange getNftObject(const std::uint16_t type, const NetlinkDeadline deadline, Fill fill)
{
    const auto sequence = nextSequence();
    NetlinkMessage message((NFNL_SUBSYS_NFTABLES << 8U) | type, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ECHO,
        sequence, NftInet);
    return fill(message) ? exchange(message.bytes(), sequence, false, NETLINK_NETFILTER, deadline) : NetlinkExchange{};
}

[[nodiscard]] bool nftUserdataMatches(const std::span<const std::uint8_t> bytes, const std::string_view comment)
{
    return !comment.empty() && bytes.size() == comment.size() + 3U && bytes[0] == 0U &&
        bytes[1] == comment.size() + 1U && bytes.back() == 0 &&
        std::ranges::equal(bytes.subspan(2, comment.size()), comment);
}

struct NftIntentTable {
    std::uint64_t handle{};
    bool marked{};
};

[[nodiscard]] std::optional<NftIntentTable> findNftIntentTable(const LinuxNftCreationIntent& intent,
    const NetlinkDeadline deadline)
{
    const auto live = getNftObject(NFT_MSG_GETTABLE, deadline, [&](auto& request) {
        return nftText(request, NFTA_TABLE_NAME, intent.table);
    });
    if (live.error == ENOENT) return NftIntentTable{};
    if (!live.complete || live.messages.size() != 1U) return std::nullopt;
    const auto& bytes = live.messages.front();
    const auto handle = readNftTableHandle(bytes);
    if (!handle) return std::nullopt;
    bool found = false;
    if (!forEachAttribute(std::span(bytes).subspan(NLMSG_LENGTH(sizeof(nfgenmsg))), [&](auto type, auto value) {
        if (type == NFTA_TABLE_USERDATA) found = nftUserdataMatches(value, intent.comment("table"));
        return true;
    })) return std::nullopt;
    return NftIntentTable{handle, found};
}

enum class NftBlockerStatus { Withdrawn, Replaced, Unverified, Absent };

[[nodiscard]] NftBlockerStatus withdrawNftBlocker(const LinuxNftTableIdentity& table,
    const RecordedNftRule& rule, const NetlinkDeadline deadline)
{
    const auto generation = linuxNftGeneration(deadline);
    if (!generation) return NftBlockerStatus::Unverified;
    const auto liveTable = getNftObject(NFT_MSG_GETTABLE, deadline, [&](auto& request) {
        return nftText(request, NFTA_TABLE_NAME, table.name);
    });
    if (liveTable.error == ENOENT) return NftBlockerStatus::Withdrawn;
    if (!liveTable.complete || liveTable.messages.size() != 1U) return NftBlockerStatus::Unverified;
    const auto liveHandle = readNftTableHandle(liveTable.messages.front());
    if (!liveHandle) return NftBlockerStatus::Unverified;
    if (liveHandle != table.handle) return NftBlockerStatus::Replaced;
    const auto liveRule = getNftObject(NFT_MSG_GETRULE, deadline, [&](auto& request) {
        return nftText(request, NFTA_RULE_TABLE, table.name) && nftText(request, NFTA_RULE_CHAIN, "output") &&
            request.append(NFTA_RULE_HANDLE, nftHandleBytes(rule.handle));
    });
    if (liveRule.error == ENOENT) return NftBlockerStatus::Withdrawn;
    if (!liveRule.complete || liveRule.messages.size() != 1U) return NftBlockerStatus::Unverified;
    const auto current = readNftBlocker(liveRule.messages.front());
    if (!current) return NftBlockerStatus::Unverified;
    if (*current != rule) return NftBlockerStatus::Replaced;
    LinuxNftRetirementPlan plan{{table.name, table.handle, {{"output", rule.handle, true, {}}}, false}};
    return eraseLinuxNftRetirement(plan, *generation, deadline)
        ? NftBlockerStatus::Withdrawn : NftBlockerStatus::Unverified;
}

[[nodiscard]] bool nftRuleIsExactReject(const std::span<const std::uint8_t> bytes)
{
    // The kernel may omit NLA_F_NESTED in dumps. Examine the exact expression
    // fields instead of comparing the native dump against an add-message blob.
    const auto fields = [](const auto payload) -> std::optional<std::map<std::uint16_t, std::span<const std::uint8_t>>> {
        std::map<std::uint16_t, std::span<const std::uint8_t>> attributes;
        if (!forEachAttribute(payload, [&](const auto type, const auto value) {
            return attributes.emplace(type, value).second;
        })) return std::nullopt;
        return attributes;
    };
    const auto list = fields(bytes);
    if (!list || list->size() != 1U || !list->contains(NFTA_LIST_ELEM)) return false;
    const auto expression = fields(list->at(NFTA_LIST_ELEM));
    if (!expression || expression->size() != 2U || !expression->contains(NFTA_EXPR_NAME) ||
        !expression->contains(NFTA_EXPR_DATA) ||
        !std::ranges::equal(expression->at(NFTA_EXPR_NAME), std::string_view("reject\0", 7))) return false;
    const auto data = fields(expression->at(NFTA_EXPR_DATA));
    std::uint32_t type{};
    std::uint8_t code{};
    return data && data->size() == 2U && data->contains(NFTA_REJECT_TYPE) && data->contains(NFTA_REJECT_ICMP_CODE) &&
        readValue(data->at(NFTA_REJECT_TYPE), type) && ntohl(type) == NFT_REJECT_ICMPX_UNREACH &&
        readValue(data->at(NFTA_REJECT_ICMP_CODE), code) && code == NFT_REJECT_ICMPX_PORT_UNREACH;
}

[[nodiscard]] bool nftRuleLocationMatches(const RoutingMessage& bytes, const std::string_view table,
    const std::string_view chain)
{
    constexpr auto start = NLMSG_LENGTH(sizeof(nfgenmsg));
    if (bytes.size() < start || bytes[NLMSG_HDRLEN] != NFPROTO_INET) return false;
    std::string_view foundTable, foundChain;
    return forEachAttribute(std::span(bytes).subspan(start), [&](const auto type, const auto value) {
        if (type != NFTA_RULE_TABLE && type != NFTA_RULE_CHAIN) return true;
        if (value.empty() || value.back() != 0U) return false;
        auto& name = type == NFTA_RULE_TABLE ? foundTable : foundChain;
        if (!name.empty()) return false;
        name = std::string_view(reinterpret_cast<const char*>(value.data()), value.size() - 1U);
        return true;
    }) && foundTable == table && foundChain == chain;
}

[[nodiscard]] NftBlockerStatus withdrawNftIntentBlocker(const LinuxNftCreationIntent& intent,
    const NetlinkDeadline deadline)
{
    const auto generation = linuxNftGeneration(deadline);
    const auto table = generation ? findNftIntentTable(intent, deadline) : std::nullopt;
    if (!table) return NftBlockerStatus::Unverified;
    if (!table->handle) return NftBlockerStatus::Absent;

    const auto comment = intent.comment("fail-closed", intent.table.starts_with("devour_u_")
        ? "devour-vpn:u1:fail-closed" : "devour-vpn:v1:fail-closed");
    const auto sequence = nextSequence();
    NetlinkMessage request((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_GETRULE,
        NLM_F_REQUEST | NLM_F_DUMP, sequence, NftInet);
    if (!nftText(request, NFTA_RULE_TABLE, intent.table) || !nftText(request, NFTA_RULE_CHAIN, "output"))
        return NftBlockerStatus::Unverified;
    const auto live = exchange(request.bytes(), sequence, true, NETLINK_NETFILTER, deadline);
    if (!live.complete) return NftBlockerStatus::Unverified;
    LinuxNftRetirementPlan plan{{intent.table, table->handle, {}, false}};
    for (const auto& bytes : live.messages) {
        const auto rule = readNftBlocker(bytes);
        if (!rule || !nftUserdataMatches(rule->comment, comment) || !nftRuleLocationMatches(bytes, intent.table, "output"))
            continue;
        if (!nftRuleIsExactReject(rule->expression) || !plan.front().objects.empty())
            return NftBlockerStatus::Replaced;
        plan.front().objects.push_back({"output", rule->handle, true, {}});
    }
    if (plan.front().objects.empty()) return NftBlockerStatus::Replaced;
    return eraseLinuxNftRetirement(plan, *generation, deadline)
        ? NftBlockerStatus::Withdrawn : NftBlockerStatus::Unverified;
}

} // namespace

bool linuxNftChildMatchesCreation(const LinuxNftRetirementTable& table,
    const LinuxNftRetirementObject& child, const NetlinkDeadline deadline)
{
    // The journal is nonblocking and its independently marked exact shape
    // is checked by the journal classifier in the normal lane.
    if (table.name == LinuxNftablesJournalTable) return true;
    const auto bytes = loadNftChildren(table.handle, table.name);
    const auto children = bytes ? splitNftCreation(*bytes) : std::nullopt;
    if (!children) return false;
    for (const auto& message : *children) {
        if (child.rule) {
            const auto saved = readNftBlocker(message);
            if (!saved || saved->handle != child.handle) continue;
            const auto live = getNftObject(NFT_MSG_GETRULE, deadline, [&](auto& request) {
                return nftText(request, NFTA_RULE_TABLE, table.name) && nftText(request, NFTA_RULE_CHAIN, child.chain) &&
                    request.append(NFTA_RULE_HANDLE, nftHandleBytes(child.handle));
            });
            return live.complete && live.messages.size() == 1U && readNftBlocker(live.messages.front()) == saved;
        }
        const auto saved = nftChainShape(message);
        if (!saved || !saved->contains(NFTA_CHAIN_HANDLE) || nftReadHandle(saved->at(NFTA_CHAIN_HANDLE)) != child.handle)
            continue;
        const auto live = getNftObject(NFT_MSG_GETCHAIN, deadline, [&](auto& request) {
            return nftText(request, NFTA_CHAIN_TABLE, table.name) && nftText(request, NFTA_CHAIN_NAME, child.chain);
        });
        return live.complete && live.messages.size() == 1U && nftChainShape(live.messages.front()) == saved;
    }
    return false;
}

std::optional<LinuxNftRetirementPlan> captureLinuxNftKernelRetirement(const std::string_view json,
    const NetlinkDeadline deadline, const std::string_view target, const bool pruneIntents,
    const bool nonceOnly) try
{
    const auto identities = classifyLinuxNftTables(json, {});
    const auto intents = readNftCreationIntents();
    if (!identities || !intents) return std::nullopt;
    const auto records = readLinuxNftGuardHandles();
    const auto prove = [&](const auto& table, const auto& child) {
        return linuxNftChildMatchesCreation(table, child, deadline);
    };
    auto plan = nonceOnly ? std::optional(LinuxNftRetirementPlan{}) :
        captureLinuxNftRetirement(json, records, prove);
    if (!plan) return std::nullopt;
    const auto entries = LinuxNftJson::parse(json).at("nftables");
    for (const auto& intent : *intents) {
        if ((!target.empty() || pruneIntents || nonceOnly) &&
            !linuxNftRetirementMatches(target, intent.table)) continue;
        const auto identity = std::ranges::find(*identities, intent.table, &LinuxNftTableIdentity::name);
        if (identity == identities->end()) {
            if (pruneIntents) forgetNftCreationIntent(intent);
            continue;
        }
        const auto liveTable = findNftIntentTable(intent, deadline);
        if (!liveTable || liveTable->handle != identity->handle) return std::nullopt;
        bool chainInventoryFailed = false;
        const auto chainMarker = [&](const std::string_view chain, const std::uint64_t chainHandle,
                                     const std::string_view marker) {
            const auto live = getNftObject(NFT_MSG_GETCHAIN, deadline, [&](auto& request) {
                return nftText(request, NFTA_CHAIN_TABLE, intent.table) &&
                    nftText(request, NFTA_CHAIN_NAME, std::string(chain));
            });
            if (!live.complete || live.messages.size() != 1U) {
                chainInventoryFailed = true;
                return false;
            }
            const auto shape = nftChainShape(live.messages.front());
            return shape && shape->contains(NFTA_CHAIN_HANDLE) && shape->contains(NFTA_CHAIN_USERDATA) &&
                nftReadHandle(shape->at(NFTA_CHAIN_HANDLE)) == chainHandle &&
                nftUserdataMatches(shape->at(NFTA_CHAIN_USERDATA), marker);
        };
        const auto finalizedGuard = intent.finalized && isLinuxNetworkRestoreGuard(intent.table);
        bool blockerInventoryFailed = false;
        const auto proveFinalized = [&](const auto& table, const auto& child) {
            if (prove(table, child)) return true;
            if (!child.rule || child.chain != "output") return false;
            // A decodable echo can still be corrupt. The boot-local nonce
            // and exact kernel reject provide an independent proof.
            const auto marker = intent.comment("fail-closed", intent.table.starts_with("devour_u_")
                ? "devour-vpn:u1:fail-closed" : "devour-vpn:v1:fail-closed");
            if (marker.empty()) return false;
            std::uint64_t rejectHandle{};
            for (const auto& entry : entries) {
                if (!entry.contains("rule")) continue;
                const auto& item = entry.at("rule");
                if (item.value("family", "") != "inet" || item.value("table", "") != intent.table ||
                    item.value("chain", "") != "output" || item.value("comment", "") != marker) continue;
                if (rejectHandle) return false;
                rejectHandle = linuxNftObjectHandle(item);
            }
            if (rejectHandle != child.handle) return false;
            const auto live = getNftObject(NFT_MSG_GETRULE, deadline, [&](auto& request) {
                return nftText(request, NFTA_RULE_TABLE, intent.table) &&
                    nftText(request, NFTA_RULE_CHAIN, child.chain) &&
                    request.append(NFTA_RULE_HANDLE, nftHandleBytes(child.handle));
            });
            if (!live.complete || live.messages.size() != 1U) {
                blockerInventoryFailed = true;
                return false;
            }
            const auto& reply = live.messages.front();
            const auto rule = readNftBlocker(reply);
            return rule && rule->handle == child.handle && nftRuleLocationMatches(reply, intent.table, "output") &&
                nftUserdataMatches(rule->comment, marker) && nftRuleIsExactReject(rule->expression);
        };
        auto table = captureLinuxNftIntentChildren(entries, *identity, intent, chainMarker,
            finalizedGuard ? LinuxNftChildProof(proveFinalized) : LinuxNftChildProof{});
        if (chainInventoryFailed || blockerInventoryFailed) return std::nullopt;
        table.whole = table.whole && liveTable->marked;
        if (!liveTable->marked && table.objects.empty()) {
            if (pruneIntents && !intent.finalized) forgetNftCreationIntent(intent);
            continue;
        }
        const auto same = std::ranges::find(*plan, table.handle, &LinuxNftRetirementTable::handle);
        if (same == plan->end()) plan->push_back(std::move(table));
        else *same = std::move(table);
    }
    return plan;
} catch (...) { return std::nullopt; }

bool replaceLinuxNftGuard(const LinuxNftGuardSpec& spec, const std::string_view inventory,
    const bool handover, const std::uint32_t generation, const NetlinkDeadline deadline)
{
    const LinuxNftOwnershipLock ownership;
    if (!ownership) return false;
    const auto recorded = readLinuxNftGuardHandles();
    const auto owned = captureLinuxNftKernelRetirement(inventory, deadline, handover ? std::string_view{} : spec.table);
    const auto live = classifyLinuxNftTables(inventory, {});
    if (!owned || !live) return false;
    std::vector<std::uint64_t> retire;
    for (const auto& table : *live) {
        if (!isLinuxNetworkRestoreGuard(table.name) || (!handover && table.name != spec.table)) continue;
        const auto proof = std::ranges::find(*owned, table.handle, &LinuxNftRetirementTable::handle);
        if (proof != owned->end() && proof->whole) retire.push_back(table.handle);
        else if (proof != owned->end() || table.name == spec.table ||
            std::ranges::find(recorded, table.handle, &LinuxNftTableIdentity::handle) != recorded.end()) return false;
    }
    const auto roles = {std::string_view("table"), std::string_view("output"), std::string_view("loopback"),
        std::string_view("tunnel"), std::string_view("endpoint"), std::string_view("fail-closed")};
    auto intent = spec.mark
        ? makeLinuxNftCreationIntent(spec.table, spec.marker, {"table", "output", "loopback", "tunnel",
            "endpoint", "fail-closed", spec.markComment})
        : makeLinuxNftCreationIntent(spec.table, spec.marker, roles);
    if (!intent) return false;
    const auto batch = buildNftGuardBatch(spec, retire, generation, &*intent);
    if (!batch || !recordLinuxNftCreationIntent(*intent)) return false;
    const auto result = exchange(batch->bytes, batch->rejectSequence, false, NETLINK_NETFILTER, deadline,
        batch->creationEchoes);
    if (!result.complete) return false;
    std::uint64_t handle{};
    const RoutingMessage* blocker{};
    RoutingMessage children;
    for (const auto& message : result.messages) {
        const auto sequence = reinterpret_cast<const nlmsghdr*>(message.data())->nlmsg_seq;
        if (sequence == batch->tableSequence) handle = readNftTableHandle(message);
        else children.insert(children.end(), message.begin(), message.end());
        if (sequence == batch->rejectSequence) blocker = &message;
    }
    if (!handle || !blocker) return false;
    if (!saveNftChildren(handle, spec.table, children)) {
        if (const auto rule = readNftBlocker(*blocker)) {
            static_cast<void>(withdrawNftBlocker({spec.table, handle, LinuxNftTableProvenance::RecordedDevour, {}},
                *rule, std::chrono::steady_clock::now() + std::chrono::seconds(1)));
        }
        return false;
    }
    for (const auto& table : recorded) {
        if (std::ranges::find(retire, table.handle) != retire.end()) forgetLinuxNftGuardHandle(table.handle, table.name);
    }
    return finalizeLinuxNftCreationIntent(*intent);
}

std::vector<std::string> withdrawLinuxRecordedNftBlockers(const std::string_view target,
    const NetlinkDeadline deadline, const bool nonceOnly)
{
    std::vector<std::string> debt;
    const auto intents = readNftCreationIntents();
    if (!nonceOnly) for (const auto& table : readLinuxNftGuardHandles()) {
        if (!isLinuxNetworkRestoreGuard(table.name) || !linuxNftRetirementMatches(target, table.name)) continue;
        if (intents && std::ranges::any_of(*intents, [&](const auto& intent) {
                return intent.table == table.name;
            })) continue;
        const auto rule = loadNftBlocker(table);
        const auto status = rule ? withdrawNftBlocker(table, *rule, deadline) : NftBlockerStatus::Unverified;
        const auto identity = "table:inet:" + table.name + ":handle:" + std::to_string(table.handle);
        if (status == NftBlockerStatus::Withdrawn) debt.push_back("fallback:guard-withdrawn:" + identity);
        else if (status == NftBlockerStatus::Replaced) debt.push_back("preserved:" + identity);
        else debt.push_back("guard:withdrawal-unverified:" + identity);
    }
    if (!intents) debt.emplace_back("table:inet:creation-intents-unavailable");
    else for (const auto& intent : *intents) {
        if (!isLinuxNetworkRestoreGuard(intent.table) ||
            !linuxNftRetirementMatches(target, intent.table)) continue;
        const auto status = withdrawNftIntentBlocker(intent, deadline);
        const auto identity = "table:inet:" + intent.table;
        if (status == NftBlockerStatus::Absent) {
            if (!nonceOnly) forgetNftCreationIntent(intent);
        }
        else if (status == NftBlockerStatus::Withdrawn) debt.push_back("fallback:guard-withdrawn:" + identity);
        else if (status == NftBlockerStatus::Replaced) debt.push_back("preserved:" + identity);
        else debt.push_back("guard:withdrawal-unverified:" + identity);
    }
    return debt;
}


// Check address provenance even if every attached route looks kernel-generated.
template <typename Address, typename Owned>
[[nodiscard]] bool linkAddressesAreOwned(const std::vector<Address>& addresses, Owned owned)
{
    return std::ranges::all_of(addresses, owned);
}

[[nodiscard]] static bool routeGeneratedByAddress(const RoutingObject& route, const unsigned index,
    const std::vector<ObservedLinkAddress>& addresses)
{
    if (route.index != index || route.protocol != RTPROT_KERNEL ||
        (route.table != RT_TABLE_MAIN && route.table != RT_TABLE_LOCAL)) return false;
    const auto& header = *reinterpret_cast<const rtmsg*>(route.tuple.data());
    if (header.rtm_src_len || header.rtm_tos || header.rtm_flags) return false;
    if (!std::ranges::all_of(route.attributes, [&](const auto& attribute) {
        switch (attribute.first) {
        case RTA_DST: case RTA_OIF: case RTA_TABLE: case RTA_PRIORITY:
            return true;
        case RTA_PREFSRC:
            return route.family == AF_INET;
        case RTA_PREF:
            return route.family == AF_INET6 && attribute.second == RoutingMessage{0U};
        default: return false;
        }
    })) return false;
    if (route.family == AF_INET6) {
        if (header.rtm_scope != RT_SCOPE_UNIVERSE) return false;
        // IPv6 installs this exact link-wide route when it brings the
        // device into addrconf, independently of address creation.
        if (header.rtm_type == RTN_MULTICAST)
            return route.table == RT_TABLE_LOCAL && route.priority == 256U &&
                route.prefixLength == 8U && route.destination == "ff00::";
    } else {
        const auto scope = header.rtm_type == RTN_LOCAL ? RT_SCOPE_HOST : RT_SCOPE_LINK;
        if (header.rtm_scope != scope) return false;
    }
    return std::ranges::any_of(addresses, [&](const auto& address) {
        const auto& prefix = address.prefix;
        if (route.family != nativeFamily(prefix.address.family)) return false;
        const auto preferred = route.attributes.find(RTA_PREFSRC);
        if (preferred != route.attributes.end() && !std::ranges::equal(preferred->second, addressBytes(prefix.address)))
            return false;
        auto bytes = prefix.address.bytes;
        const auto bits = familyBytes(prefix.address.family) * 8U;
        if (route.table == RT_TABLE_MAIN && header.rtm_type == RTN_UNICAST &&
            route.prefixLength == prefix.prefixLength) {
            const auto metric = address.metric == 0U && route.family == AF_INET6 ? 256U : address.metric;
            if (route.priority != metric) return false;
            for (auto bit = static_cast<std::size_t>(prefix.prefixLength); bit < bits; ++bit)
                bytes[bit / 8U] &= static_cast<std::uint8_t>(~(0x80U >> (bit % 8U)));
        } else if (route.table == RT_TABLE_LOCAL && route.prefixLength == bits) {
            if (route.priority != 0U) return false;
            if (header.rtm_type == RTN_BROADCAST && route.family == AF_INET) {
                // IPv4 installs local-table broadcast entries at the two ends.
                auto last = bytes;
                for (auto bit = static_cast<std::size_t>(prefix.prefixLength); bit < bits; ++bit) {
                    const auto mask = static_cast<std::uint8_t>(0x80U >> (bit % 8U));
                    bytes[bit / 8U] &= static_cast<std::uint8_t>(~mask);
                    last[bit / 8U] |= mask;
                }
                const auto dst = route.attributes.find(RTA_DST);
                return dst != route.attributes.end() &&
                    (std::equal(dst->second.begin(), dst->second.end(), bytes.begin()) ||
                     std::equal(dst->second.begin(), dst->second.end(), last.begin()));
            }
            if (header.rtm_type != RTN_LOCAL) return false;
        } else return false;
        const auto dst = route.attributes.find(RTA_DST);
        return dst != route.attributes.end() &&
            std::equal(dst->second.begin(), dst->second.end(), bytes.begin());
    });
}

[[nodiscard]] static bool routePrefersAddress(const RoutingObject& route, const WireGuardIpAddress& address)
{
    const auto preferred = route.attributes.find(RTA_PREFSRC);
    return route.family == nativeFamily(address.family) && preferred != route.attributes.end() &&
        std::ranges::equal(preferred->second, addressBytes(address));
}

[[nodiscard]] static bool ownsLinkAddress(const LinuxOwnedLink& link, const ObservedLinkAddress& address,
    const std::span<const WireGuardIpPrefix> engineAddresses)
{
    return hasAddressReceipt(link, address) || (link.owned() && link.name == Hysteria2TunnelInterfaceName &&
        std::ranges::equal(engineAddresses, LinuxHysteria2TunnelAddresses) &&
        !address.peer && std::ranges::find(engineAddresses, address.prefix) != engineAddresses.end());
}

LinuxLinkDependencies linuxTunnelLinkDependencies(const LinuxOwnedLink& link, const NetlinkDeadline deadline,
    const std::span<const WireGuardIpPrefix> engineAddresses) noexcept
try {
    const auto addresses = readLinkAddresses(link.index, deadline);
    if (!addresses) return LinuxLinkDependencies::Unverified;
    if (!linkAddressesAreOwned(*addresses, [&](const auto& address) { return ownsLinkAddress(link, address, engineAddresses); })) {
        std::fputs("Devour retained a link with foreign addresses\n", stderr);
        return LinuxLinkDependencies::Foreign;
    }
    const auto routes = routingInventory(RTM_NEWROUTE, deadline);
    if (!routes) return LinuxLinkDependencies::Unverified;
    std::optional<Nexthops> nexthops;
    const bool safe = std::ranges::none_of(*routes, [&](const RoutingObject& route) {
        return !routeGeneratedByAddress(route, link.index, *addresses) &&
            (routeMayUseLink(route, link.index, deadline, nexthops) || std::ranges::any_of(*addresses,
                [&](const auto& address) { return routePrefersAddress(route, address.prefix.address); }));
    });
    if (!safe) std::fputs("Devour retained a link with foreign or unverified routes\n", stderr);
    return safe ? LinuxLinkDependencies::OwnedOnly : LinuxLinkDependencies::Foreign;
} catch (...) {
    return LinuxLinkDependencies::Unverified;
}

bool retireLinuxOwnedLinkAddresses(const LinuxOwnedLink& link, const NetlinkDeadline deadline,
    const std::span<const WireGuardIpPrefix> engineAddresses) noexcept try
{
    if (!link.owned()) return true;
    const auto addresses = readLinkAddresses(link.index, deadline);
    if (!addresses) return false;
    bool complete = true;
    const auto owned = [&](const auto& address) { return ownsLinkAddress(link, address, engineAddresses); };
    for (const auto& address : *addresses) {
        if (!owned(address)) continue;
        if (findLinuxOwnedTunnelLink(link.name, deadline) != std::optional(link)) return false;
        const auto current = readLinkAddresses(link.index, deadline);
        if (!current) return false;
        const auto match = std::ranges::find_if(*current, [&](const auto& live) {
            return live.prefix == address.prefix && live.metric == address.metric && owned(live);
        });
        if (match == current->end()) continue;
        const auto& prefix = match->prefix;
        // Deleting a primary IPv4 address can cascade to secondary addresses.
        // Leave it for supervised cleanup when that would risk a foreign peer address.
        if (prefix.address.family == WireGuardAddressFamily::Ipv4 && !(match->flags & IFA_F_SECONDARY) &&
            std::ranges::any_of(*current, [&](const auto& other) {
                if (!(other.flags & IFA_F_SECONDARY) || other.prefix.address.family != prefix.address.family ||
                    other.prefix.prefixLength != prefix.prefixLength || owned(other)) return false;
                const auto& secondaryNetwork = other.peer ? *other.peer : other.prefix.address;
                for (unsigned int bit = 0; bit < prefix.prefixLength; ++bit) {
                    if ((prefix.address.bytes[bit / 8U] ^ secondaryNetwork.bytes[bit / 8U]) &
                        (128U >> (bit % 8U))) return false;
                }
                return true;
            })) {
            complete = false;
            continue;
        }
        // Deleting an address can flush or rewrite an independent route
        // that uses this exact preferred source, even via another link.
        const auto routes = routingInventory(RTM_NEWROUTE, deadline);
        if (!routes || std::ranges::any_of(*routes, [&](const auto& route) {
                return routePrefersAddress(route, prefix.address) && !routeGeneratedByAddress(route, link.index, {*match});
            })) {
            complete = false;
            continue;
        }
        const auto sequence = nextSequence();
        const ifaddrmsg selector{.ifa_family = nativeFamily(prefix.address.family),
            .ifa_prefixlen = prefix.prefixLength, .ifa_index = link.index};
        NetlinkMessage request(RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK, sequence, selector);
        if (!request.append(IFA_LOCAL, addressBytes(prefix.address)) ||
            !request.append(IFA_ADDRESS, addressBytes(prefix.address)) ||
            !request.appendValue(IFA_RT_PRIORITY, match->metric) ||
            findLinuxOwnedTunnelLink(link.name, deadline) != std::optional(link) ||
            !mutationSucceeded(exchange(request.bytes(), sequence, false, NETLINK_ROUTE, deadline), true)) {
            complete = false;
            continue;
        }
        const auto final = addressReceipt(link, *match);
        static_cast<void>(linux_ownership_detail::forgetReceipt(final));
        static_cast<void>(linux_ownership_detail::forgetReceipt(addressIntentPrefix(link.name) + final));
    }
    if (!complete || findLinuxOwnedTunnelLink(link.name, deadline) != std::optional(link)) return false;
    const auto remaining = readLinkAddresses(link.index, deadline);
    return remaining && std::ranges::none_of(*remaining, owned);
} catch (...) { return false; }

void forgetLinuxLinkAddressReceipts(const LinuxOwnedLink& link) noexcept
try {
    const auto prefix = addressReceiptPrefix(link);
    const auto intent = addressIntentPrefix(link.name);
    if (prefix.empty() || intent.empty()) return;
    for (const auto& stem : {prefix, intent + prefix}) {
        const auto entries = linux_ownership_detail::listReceipts(stem);
        if (entries) for (const auto& entry : *entries) linux_ownership_detail::forgetReceipt(entry);
    }
} catch (...) {}

bool clearAbsentLinuxAddressIntents(const std::vector<LinuxOwnedLink>& links, const NetlinkDeadline deadline,
    const std::string_view name) noexcept try
{
    const auto entries = linux_ownership_detail::listReceipts(addressIntentPrefix(name));
    if (!entries || entries->empty()) return entries.has_value();
    std::vector<std::string> matched;
    for (const auto& link : links) {
        if ((!name.empty() && link.name != name) || !link.owned() || !hasLinuxTunnelLinkReceipt(link, deadline)) continue;
        const auto prefix = addressIntentPrefix(link.name) + addressReceiptPrefix(link);
        if (std::ranges::none_of(*entries, [&](const auto& record) { return record.starts_with(prefix); })) continue;
        const auto addresses = readLinkAddresses(link.index, deadline);
        if (!addresses) return false;
        for (const auto& address : *addresses) {
            const auto final = addressReceipt(link, address);
            if (!final.empty()) matched.push_back(addressIntentPrefix(link.name) + final);
        }
    }
    bool complete = true;
    for (const auto& entry : *entries) {
        if (std::ranges::find(matched, entry) == matched.end())
            complete = linux_ownership_detail::forgetReceipt(entry) && complete;
    }
    return complete;
} catch (...) { return false; }

[[nodiscard]] static std::vector<std::string> routingReceiptNames()
{
    std::vector<std::string> names{"rbaw0", "rbxr0", "rbov0", std::string(Hysteria2TunnelInterfaceName)};
    for (unsigned int i = 0; i < 100; ++i) names.push_back("rbwg" + std::to_string(i));
    return names;
}

std::optional<LinuxRoutingRetirementPlan> captureLinuxRoutingRetirement(const NetlinkDeadline deadline,
    const std::vector<LinuxWireGuardNetworkPlan>& policies)
{
    const auto links = inspectLinuxTunnelLinks(deadline);
    if (!links) return std::nullopt;
    LinuxRoutingRetirementPlan plan;
    for (const auto& link : *links) if (hasLinuxTunnelLinkReceipt(link, deadline)) plan.links.push_back(link);
    for (const auto& link : plan.links) {
        const auto saved = std::ranges::find(policies, link.name, &LinuxWireGuardNetworkPlan::interfaceName);
        if (saved != policies.end()) {
            plan.linkPolicies.push_back({link.index, saved->interfaceAddresses, saved->dnsServers,
                std::ranges::any_of(saved->routes, [](const auto& route) { return route.prefixLength == 0U; }),
                link.name == Hysteria2TunnelInterfaceName &&
                    std::ranges::equal(saved->interfaceAddresses, LinuxHysteria2TunnelAddresses)});
        }
    }
    const RoutingReceiptStore store;
    const RoutingWriteAheadStore writeAhead;
    for (const auto& name : routingReceiptNames()) {
        auto records = routingRecoveryRecords(store.load(name), writeAhead.load(name));
        for (auto& record : records) plan.objects.push_back(std::move(record));
    }
    return plan;
}

std::vector<std::string> applyLinuxRoutingRetirement(const NetlinkDeadline deadline,
    const LinuxRoutingRetirementPlan& plan, const LinuxRestoreDnsRevert& revertDns)
{
    using namespace std::chrono_literals;
    const auto step = [&] { return (std::min)(deadline, std::chrono::steady_clock::now() + 500ms); };
    std::vector<std::string> debt;
    if (std::ranges::any_of(plan.objects, [](const auto& object) { return !decodeRoutingRecord(object); }))
        return {"routing:invalid-retirement-plan"};
    {
        const RoutingReceiptStore store;
        const RoutingWriteAheadStore writeAhead;
        std::map<std::string, RoutingReceipts> current;
        std::vector<std::string> unreadable;
        LinuxRoutingRetirementPlan routing;
        if (!writeAhead.available()) debt.push_back("routing:write-ahead-unavailable");
        for (const auto& name : routingReceiptNames()) {
            const auto ledger = store.load(name);
            const auto intents = writeAhead.load(name);
            if (!intents && writeAhead.available()) debt.push_back("routing-write-ahead:" + name);
            const auto link = std::ranges::find(plan.links, name, &LinuxOwnedLink::name);
            const bool planned = link != plan.links.end() &&
                std::ranges::find(plan.linkPolicies, link->index, &LinuxRetirementLinkPolicy::index) != plan.linkPolicies.end();
            if (!ledger && (store.present(name) || (intents && !intents->empty()) ||
                    planned)) {
                debt.push_back(std::string(intents ? "preserved:routing-receipt:" : "routing-receipt:") + name);
                if (intents) unreadable.push_back(name);
            }
            auto records = routingRecoveryRecords(ledger, intents);
            routing.objects.insert(routing.objects.end(), records.begin(), records.end());
            if (!records.empty()) current.emplace(name, std::move(records));
        }
        // Reload both stores so a saved plan cannot revive a retired nonce.
        const auto retired = applyRoutingRetirement(routing,
            [&](const auto type) { return routingInventory(type, step()); },
            [&](const auto& object) {
                const auto link = std::ranges::find(plan.links, object.index, &LinuxOwnedLink::index);
                if (link != plan.links.end()) {
                    const auto links = inspectLinuxTunnelLinks(step());
                    if (!links || std::ranges::find(*links, *link) == links->end()) return false;
                }
                return deleteRecordedRoutingObject(object, step());
            }, debt);
        for (auto& [name, records] : current) {
            if (std::erase_if(records, [&](const auto& record) {
                const auto object = decodeRoutingRecord(record);
                if (!object || std::ranges::none_of(retired, [&](const auto& item) {
                        return item.nonce == object->nonce && item.type == object->type && item.tuple == object->tuple;
                    })) return false;
                if (!object->writeAhead || writeAhead.forget(name, object->nonce)) return true;
                debt.push_back("routing-write-ahead:" + name);
                return false;
            }) && store.available() && !store.save(name, records)) debt.push_back("routing-receipt:" + name);
        }
        for (const auto& name : unreadable) {
            const auto records = current.find(name);
            // A malformed ledger with no remaining owned tuples is safe to
            // reinitialize. A concurrently locked ledger stays unchanged.
            if (records == current.end() && store.available() && !store.save(name, {}))
                debt.push_back("routing-receipt:" + name);
        }
    }
    const auto linkPolicy = [&](const auto& link) -> const LinuxRetirementLinkPolicy* {
        const auto found = std::ranges::find(plan.linkPolicies, link.index, &LinuxRetirementLinkPolicy::index);
        return found == plan.linkPolicies.end() ? nullptr : &*found;
    };
    const auto liveLinks = inspectLinuxTunnelLinks(step());
    if (!liveLinks) debt.push_back("links:retirement-inventory-unavailable");
    else applyRoutingLinkRetirement(plan, [&](const auto& link, bool* retained) {
        const auto linkDeadline = (std::min)(deadline, std::chrono::steady_clock::now() + 2s);
        const auto* policy = linkPolicy(link);
        const auto engineAddresses = policy && policy->engineManagedAddresses ?
            std::span<const WireGuardIpPrefix>(policy->addresses) : std::span<const WireGuardIpPrefix>{};
        return removeLinuxOwnedTunnelLink(link, linkDeadline,
            [&](const auto& current, const auto dnsDeadline, bool* foreignDns) {
                const auto mayDelete = revertDns(current, policy, dnsDeadline);
                if (!mayDelete) return false;
                *foreignDns = !*mayDelete;
                return true;
            }, retained, engineAddresses);
    }, debt, [&](const auto& link) {
        return std::ranges::find(*liveLinks, link) != liveLinks->end() && hasLinuxTunnelLinkReceipt(link, step());
    });
    const auto links = inspectLinuxTunnelLinks(step());
    const auto rules = routingInventory(RTM_NEWRULE, step());
    const auto routes = routingInventory(RTM_NEWROUTE, step());
    if (!links) debt.push_back("links:unverified");
    else {
        if (!clearAbsentLinuxTunnelLinkIntents(*links, step()) || !clearAbsentLinuxAddressIntents(*links, step()))
            debt.push_back("link-address-intents:unverified");
        for (const auto& link : *links) debt.push_back("preserved:link:" + link.name);
    }
    if (!rules) debt.push_back("rules:unverified");
    else for (const auto& rule : *rules) {
        if (useDevourTable(rule.table) || useDevourPriority(rule)) debt.push_back("preserved:" + routingDebt(rule));
    }
    std::optional<Nexthops> nexthops;
    if (!routes) debt.push_back("routes:unverified");
    else for (const auto& route : *routes) {
        const auto& candidates = links ? *links : plan.links;
        const auto link = std::ranges::find_if(candidates, [&](const auto& candidate) {
            return routeMayUseLink(route, candidate.index, step(), nexthops);
        });
        if (useDevourTable(route.table) || link != candidates.end())
            debt.push_back("preserved:" + routingDebt(route, link != candidates.end() ? link->name : std::string{}));
    }
    return debt;
}

} // namespace devour::agent

#endif
