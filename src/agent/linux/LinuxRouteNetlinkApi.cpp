#include "agent/linux/LinuxRouteNetlinkApi.h"

#if defined(__linux__)

#include <fcntl.h>
#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <string>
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
    const bool dump)
{
    OwnedSocket socket(::socket(
        AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE));
    if (!socket) {
        return {};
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
    std::array<std::uint8_t, MaximumNetlinkMessageBytes> buffer{};
    for (std::size_t datagram = 0U;
         datagram < MaximumNetlinkDatagrams;
         ++datagram) {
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
            if (header->nlmsg_seq != sequence) {
                std::fprintf(
                    stderr,
                    "Devour Linux route netlink response ignored: "
                    "expected_sequence=%u actual_sequence=%u\n",
                    sequence,
                    header->nlmsg_seq);
                continue;
            }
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
                if (!dump) {
                    result.complete = true;
                    return result;
                }
                continue;
            }
            if (header->nlmsg_type == NLMSG_DONE) {
                result.complete = dump;
                return result;
            }
            result.messages.emplace_back(
                reinterpret_cast<const std::uint8_t*>(header),
                reinterpret_cast<const std::uint8_t*>(header) +
                    header->nlmsg_len);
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

[[nodiscard]] bool mutateAddress(
    const unsigned int index,
    const WireGuardIpPrefix& prefix,
    const bool removing)
{
    const std::uint32_t sequence = nextSequence();
    ifaddrmsg address{};
    address.ifa_family = nativeFamily(prefix.address.family);
    address.ifa_prefixlen = prefix.prefixLength;
    address.ifa_scope = RT_SCOPE_UNIVERSE;
    address.ifa_index = index;
    const std::uint16_t flags = removing
        ? static_cast<std::uint16_t>(NLM_F_REQUEST | NLM_F_ACK)
        : static_cast<std::uint16_t>(
              NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    NetlinkMessage message(
        removing ? RTM_DELADDR : RTM_NEWADDR,
        flags, sequence, address);
    if (!message.append(IFA_LOCAL, addressBytes(prefix.address)) ||
        !message.append(IFA_ADDRESS, addressBytes(prefix.address))) {
        return false;
    }
    return mutationSucceeded(
        exchange(message.bytes(), sequence, false), removing);
}

[[nodiscard]] bool mutateRoute(
    const unsigned int index,
    const std::uint32_t table,
    const WireGuardIpPrefix& prefix,
    const bool removing)
{
    const std::uint32_t sequence = nextSequence();
    rtmsg route{};
    route.rtm_family = nativeFamily(prefix.address.family);
    route.rtm_dst_len = prefix.prefixLength;
    route.rtm_table = RT_TABLE_UNSPEC;
    route.rtm_protocol = RTPROT_STATIC;
    route.rtm_scope = nativeRouteScope(prefix.address.family);
    route.rtm_type = RTN_UNICAST;
    const std::uint16_t flags = removing
        ? static_cast<std::uint16_t>(NLM_F_REQUEST | NLM_F_ACK)
        : static_cast<std::uint16_t>(
              NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    NetlinkMessage message(
        removing ? RTM_DELROUTE : RTM_NEWROUTE,
        flags, sequence, route);
    bool complete = message.appendValue(RTA_TABLE, table) &&
        message.appendValue(RTA_OIF, index);
    if (prefix.prefixLength != 0U) {
        complete = complete &&
            message.append(RTA_DST, addressBytes(prefix.address));
    }
    return complete && mutationSucceeded(
        exchange(message.bytes(), sequence, false), removing);
}

[[nodiscard]] bool mutateRule(
    const WireGuardAddressFamily family,
    const std::uint32_t table,
    const std::uint32_t priority,
    const std::optional<std::uint32_t> firewallMark,
    const std::optional<WireGuardIpPrefix>& destination,
    const bool removing)
{
    const std::uint32_t sequence = nextSequence();
    fib_rule_hdr rule{};
    rule.family = nativeFamily(family);
    rule.action = FR_ACT_TO_TBL;
    if (destination.has_value()) {
        rule.dst_len = destination->prefixLength;
    }
    const std::uint16_t flags = removing
        ? static_cast<std::uint16_t>(NLM_F_REQUEST | NLM_F_ACK)
        : static_cast<std::uint16_t>(
              NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    NetlinkMessage message(
        removing ? RTM_DELRULE : RTM_NEWRULE,
        flags, sequence, rule);
    bool complete = message.appendValue(FRA_TABLE, table) &&
        message.appendValue(FRA_PRIORITY, priority);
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
    return complete && mutationSucceeded(
        exchange(message.bytes(), sequence, false), removing);
}

template <typename Payload>
[[nodiscard]] NetlinkExchange dump(
    const std::uint16_t type,
    const Payload& payload)
{
    const std::uint32_t sequence = nextSequence();
    NetlinkMessage message(
        type, NLM_F_REQUEST | NLM_F_DUMP, sequence, payload);
    return exchange(message.bytes(), sequence, true);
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

[[nodiscard]] bool observeAddresses(
    const unsigned int index,
    const LinuxWireGuardNetworkPlan& plan)
{
    ifaddrmsg request{};
    request.ifa_family = AF_UNSPEC;
    const auto response = dump(RTM_GETADDR, request);
    if (!response.complete) {
        return false;
    }
    std::vector<WireGuardIpPrefix> observed;
    for (const auto& bytes : response.messages) {
        if (bytes.size() < NLMSG_LENGTH(sizeof(ifaddrmsg))) {
            return false;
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
        bool haveLocal = false;
        const auto attributes = std::span<const std::uint8_t>(
            bytes.data() + NLMSG_LENGTH(sizeof(ifaddrmsg)),
            header->nlmsg_len - NLMSG_LENGTH(sizeof(ifaddrmsg)));
        if (!forEachAttribute(
                attributes,
                [&](const std::uint16_t type, const auto value) {
                    if (type != IFA_LOCAL && type != IFA_ADDRESS) {
                        return true;
                    }
                    WireGuardIpAddress candidate{.family = *family};
                    if (!parsePrefixAddress(value, *family, candidate) ||
                        (haveLocal && candidate != prefix.address)) {
                        return false;
                    }
                    prefix.address = candidate;
                    haveLocal = true;
                    return true;
                })) {
            return false;
        }
        if (haveLocal) {
            observed.push_back(prefix);
        }
    }
    return std::ranges::all_of(
        plan.interfaceAddresses,
        [&](const WireGuardIpPrefix& expected) {
            return std::ranges::count(observed, expected) == 1;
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
    if (!haveDestination || route->rtm_protocol != RTPROT_STATIC ||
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
        if (!haveDestination || rule->action != FR_ACT_TO_TBL ||
            (snapshot.firewallMark.has_value() &&
             markMask != (std::numeric_limits<std::uint32_t>::max)()) ||
            (!snapshot.firewallMark.has_value() && markMask.has_value())) {
            return false;
        }
        observed.push_back(snapshot);
    }
    return std::ranges::is_permutation(observed, expected);
}

[[nodiscard]] bool mutateRules(
    const LinuxWireGuardNetworkPlan& plan,
    const bool removing)
{
    auto rules = expectedRules(plan);
    if (rules.empty()) {
        return false;
    }
    if (removing) {
        std::ranges::reverse(rules);
    }
    bool succeeded = true;
    for (const auto& rule : rules) {
        const std::optional<WireGuardIpPrefix> destination =
            rule.firewallMark.has_value()
            ? std::nullopt
            : std::optional(rule.destination);
        succeeded = mutateRule(
            rule.family, rule.table, rule.priority,
            rule.firewallMark, destination, removing) && succeeded;
    }
    return succeeded;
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

[[nodiscard]] std::optional<std::uint32_t> netlinkRulePriority(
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
    std::optional<std::uint32_t> priority;
    const auto attributes = std::span<const std::uint8_t>(
        bytes.data() + NLMSG_LENGTH(sizeof(fib_rule_hdr)),
        header->nlmsg_len - NLMSG_LENGTH(sizeof(fib_rule_hdr)));
    if (!forEachAttribute(
            attributes,
            [&](const std::uint16_t type, const auto value) {
                if (type != FRA_PRIORITY) {
                    return true;
                }
                std::uint32_t parsed = 0U;
                if (priority.has_value() || !readValue(value, parsed)) {
                    return false;
                }
                priority = parsed;
                return true;
            })) {
        return std::nullopt;
    }
    return priority;
}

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

// `report` prints the first refused rule shape; the bounded settle wait in
// apply() stays quiet until its final attempt.
[[nodiscard]] std::optional<std::vector<HysteriaPolicyRule>>
hysteriaPolicyRules(const bool requireComplete, const bool report = true)
{
    fib_rule_hdr request{};
    request.family = AF_UNSPEC;
    const auto response = dump(RTM_GETRULE, request);
    if (!response.complete) {
        return std::nullopt;
    }
    constexpr std::size_t KindCount = static_cast<std::size_t>(
        HysteriaPolicyRuleKind::Count);
    std::array<std::size_t, KindCount> counts{};
    std::optional<std::uint32_t> dynamicTable;
    std::vector<HysteriaPolicyRule> owned;
    for (const auto& bytes : response.messages) {
        const auto priority = netlinkRulePriority(bytes);
        if (!priority.has_value() || *priority < 9000U ||
            *priority > 9010U) {
            continue;
        }
        const auto parsed = parseHysteriaPolicyRule(bytes);
        if (!parsed.has_value() && !report) {
            return std::nullopt;
        }
        if (!parsed.has_value()) {
            const auto* diagnosticHeader =
                reinterpret_cast<const nlmsghdr*>(bytes.data());
            const auto* diagnosticRule =
                reinterpret_cast<const fib_rule_hdr*>(
                    NLMSG_DATA(diagnosticHeader));
            std::fprintf(
                stderr,
                "Devour Hysteria policy rule parse failed: priority=%u "
                "family=%u action=%u flags=%u table=%u src=%u dst=%u\n",
                *priority,
                static_cast<unsigned int>(diagnosticRule->family),
                static_cast<unsigned int>(diagnosticRule->action),
                diagnosticRule->flags,
                static_cast<unsigned int>(diagnosticRule->table),
                static_cast<unsigned int>(diagnosticRule->src_len),
                static_cast<unsigned int>(diagnosticRule->dst_len));
            const auto diagnosticAttributes = std::span<const std::uint8_t>(
                bytes.data() + NLMSG_LENGTH(sizeof(fib_rule_hdr)),
                diagnosticHeader->nlmsg_len -
                    NLMSG_LENGTH(sizeof(fib_rule_hdr)));
            (void)forEachAttribute(
                diagnosticAttributes,
                [](const std::uint16_t type, const auto value) {
                    std::fprintf(
                        stderr,
                        "Devour Hysteria policy rule attribute: "
                        "type=%u bytes=%zu\n",
                        static_cast<unsigned int>(type), value.size());
                    return true;
                });
            return std::nullopt;
        }
        const auto kind = classifyHysteriaRule(*parsed);
        if (!kind.has_value() && !report) {
            return std::nullopt;
        }
        if (!kind.has_value()) {
            std::fprintf(
                stderr,
                "Devour Hysteria policy rule shape mismatch: family=%u "
                "priority=%u action=%u flags=%u table=%u dst=%u "
                "suppress=%u ports=%u-%u mask=%u protocol=%u goto=%u\n",
                static_cast<unsigned int>(parsed->family),
                parsed->priority,
                static_cast<unsigned int>(parsed->action),
                parsed->flags, parsed->table,
                static_cast<unsigned int>(parsed->destinationLength),
                parsed->suppressPrefixLength.value_or(
                    (std::numeric_limits<std::uint32_t>::max)()),
                parsed->destinationPorts.has_value()
                    ? parsed->destinationPorts->first
                    : 0U,
                parsed->destinationPorts.has_value()
                    ? parsed->destinationPorts->second
                    : 0U,
                parsed->destinationPortMask.value_or(0U),
                parsed->ipProtocol.value_or(0U),
                parsed->gotoPriority.value_or(0U));
            return std::nullopt;
        }
        const std::size_t index = static_cast<std::size_t>(*kind);
        if (++counts[index] != 1U) {
            return std::nullopt;
        }
        if (*kind == HysteriaPolicyRuleKind::Ipv4TunnelAddress ||
            *kind == HysteriaPolicyRuleKind::Ipv4TunnelTable ||
            *kind == HysteriaPolicyRuleKind::Ipv6TunnelTable) {
            if (dynamicTable.has_value() && *dynamicTable != parsed->table) {
                return std::nullopt;
            }
            dynamicTable = parsed->table;
        }
        owned.push_back(*parsed);
    }
    if (requireComplete &&
        (!dynamicTable.has_value() ||
         !std::ranges::all_of(counts, [](const std::size_t count) {
             return count == 1U;
         }))) {
        if (report) {
            // One digit per HysteriaPolicyRuleKind, in enum order.
            char observed[KindCount + 1U]{};
            for (std::size_t index = 0U; index < KindCount; ++index) {
                observed[index] = static_cast<char>('0' + (std::min)(counts[index], std::size_t{9U}));
            }
            std::fprintf(stderr,
                "Devour Hysteria policy rules incomplete: kinds=%s table=%u\n",
                observed, dynamicTable.value_or(0U));
        }
        return std::nullopt;
    }
    return owned;
}

[[nodiscard]] bool removeHysteriaPolicyRule(
    const HysteriaPolicyRule& rule)
{
    if (rule.message.size() < sizeof(nlmsghdr)) {
        return false;
    }
    auto message = rule.message;
    auto* header = reinterpret_cast<nlmsghdr*>(message.data());
    const std::uint32_t sequence = nextSequence();
    header->nlmsg_type = RTM_DELRULE;
    header->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    header->nlmsg_seq = sequence;
    header->nlmsg_pid = 0U;
    return mutationSucceeded(exchange(message, sequence, false), true);
}

constexpr auto HysteriaRuleSettleTimeout = std::chrono::seconds(3);

class LinuxHysteria2RouteNetworkApi final :
    public ILinuxUserspaceNetworkApi {
public:
    [[nodiscard]] bool apply(
        const LinuxUserspaceTunnelPlan& plan) override
    {
        if (!validPlan(plan)) {
            return false;
        }
        // The engine adds its policy rules one at a time after it reports
        // TUN readiness. Until the terminal 9010 rule exists, the kernel
        // dumps the ICMP GOTO as FIB_RULE_UNRESOLVED. Wait, bounded, for the
        // complete exact set; the shape requirements are never relaxed.
        const auto deadline =
            std::chrono::steady_clock::now() + HysteriaRuleSettleTimeout;
        for (;;) {
            const bool last = std::chrono::steady_clock::now() >= deadline;
            if (hysteriaPolicyRules(true, last).has_value()) {
                return true;
            }
            if (last) {
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }

    [[nodiscard]] bool observe(
        const LinuxUserspaceTunnelPlan& plan) override
    {
        return validPlan(plan) &&
            hysteriaPolicyRules(true).has_value();
    }

    [[nodiscard]] bool remove(
        const LinuxUserspaceTunnelPlan& plan) override
    {
        if (!validPlan(plan)) {
            return false;
        }
        const auto rules = hysteriaPolicyRules(false);
        if (!rules.has_value()) {
            return false;
        }
        bool succeeded = true;
        for (auto iterator = rules->rbegin(); iterator != rules->rend();
             ++iterator) {
            succeeded = removeHysteriaPolicyRule(*iterator) && succeeded;
        }
        const auto remaining = hysteriaPolicyRules(false);
        return succeeded && remaining.has_value() && remaining->empty();
    }

private:
    [[nodiscard]] static bool validPlan(
        const LinuxUserspaceTunnelPlan& plan) noexcept
    {
        return isValidLinuxUserspaceTunnelPlan(plan) &&
            plan.guardId == "hy2" && plan.interfaceName == "DevourHy2" &&
            plan.transport == LinuxUserspaceEndpointTransport::Udp;
    }
};

class LinuxRouteNetlinkApi final : public ILinuxRouteConfigurationApi {
public:
    [[nodiscard]] bool apply(
        const LinuxWireGuardNetworkPlan& plan) override
    {
        if (!isValidLinuxWireGuardNetworkPlan(plan) ||
            !interfaceOrdinal(plan.interfaceName).has_value()) {
            return false;
        }
        const unsigned int index = if_nametoindex(plan.interfaceName.c_str());
        if (index == 0U || !mutateLink(index, plan.mtu)) {
            return false;
        }
        bool complete = true;
        for (const auto& address : plan.interfaceAddresses) {
            complete = complete && mutateAddress(index, address, false);
        }
        for (const auto& route : plan.routes) {
            complete = complete && mutateRoute(
                index, plan.routingTable, route, false);
        }
        complete = complete && mutateRules(plan, false);
        const bool linkObserved = complete && observeLink(index, plan.mtu);
        const bool addressesObserved =
            linkObserved && observeAddresses(index, plan);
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
        const unsigned int index = if_nametoindex(plan.interfaceName.c_str());
        return index != 0U && observeLink(index, plan.mtu) &&
            observeAddresses(index, plan) && observeRoutes(index, plan) &&
            observeRules(plan);
    }

    [[nodiscard]] bool remove(
        const LinuxWireGuardNetworkPlan& plan) override
    {
        if (!isValidLinuxWireGuardNetworkPlan(plan) ||
            !interfaceOrdinal(plan.interfaceName).has_value()) {
            return false;
        }
        const unsigned int index = if_nametoindex(plan.interfaceName.c_str());
        bool succeeded = mutateRules(plan, true);
        if (index == 0U) {
            return succeeded;
        }
        for (auto route = plan.routes.rbegin(); route != plan.routes.rend();
             ++route) {
            succeeded = mutateRoute(
                index, plan.routingTable, *route, true) && succeeded;
        }
        for (auto address = plan.interfaceAddresses.rbegin();
             address != plan.interfaceAddresses.rend(); ++address) {
            succeeded = mutateAddress(index, *address, true) && succeeded;
        }
        return succeeded;
    }
};

} // namespace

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

} // namespace devour::agent

#endif
