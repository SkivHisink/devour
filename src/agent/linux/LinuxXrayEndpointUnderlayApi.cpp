#include "agent/linux/LinuxXrayEndpointUnderlayApi.h"

#include "agent/linux/LinuxWireGuardRuntime.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <ranges>
#include <span>
#include <stdexcept>
#include <utility>

#if defined(__linux__)
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <vector>
#endif

namespace devour::agent {
namespace {

[[nodiscard]] bool validRoute(
    const LinuxXrayBestRoute& route,
    const WireGuardIpAddress& address) noexcept
{
    return route.address == address && route.interfaceIndex != 0U &&
        isCanonicalLinuxTunnelInterfaceName(route.interfaceName) &&
        !isCanonicalLinuxManagedTunnelInterfaceName(route.interfaceName);
}

#if defined(__linux__)

constexpr std::size_t NetlinkAlignment = 4U;
constexpr std::size_t MaximumNetlinkMessageBytes = 64U * 1024U;
constexpr long NetlinkTimeoutSeconds = 5L;

[[nodiscard]] constexpr std::size_t aligned(
    const std::size_t value) noexcept
{
    return (value + NetlinkAlignment - 1U) & ~(NetlinkAlignment - 1U);
}

[[nodiscard]] std::uint32_t nextSequence() noexcept
{
    static std::atomic<std::uint32_t> sequence{1U};
    std::uint32_t result = sequence.fetch_add(1U, std::memory_order_relaxed);
    if (result == 0U) {
        result = sequence.fetch_add(1U, std::memory_order_relaxed);
    }
    return result;
}

class OwnedDescriptor final {
public:
    explicit OwnedDescriptor(const int value = -1) noexcept : value_(value) {}
    OwnedDescriptor(const OwnedDescriptor&) = delete;
    OwnedDescriptor& operator=(const OwnedDescriptor&) = delete;
    ~OwnedDescriptor()
    {
        if (value_ >= 0) {
            (void)close(value_);
        }
    }
    [[nodiscard]] int get() const noexcept { return value_; }
    [[nodiscard]] explicit operator bool() const noexcept
    {
        return value_ >= 0;
    }

private:
    int value_{-1};
};

[[nodiscard]] constexpr std::uint8_t nativeFamily(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
}

[[nodiscard]] constexpr std::size_t familyBytes(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4 ? 4U : 16U;
}

[[nodiscard]] bool appendAttribute(
    std::vector<std::uint8_t>& bytes,
    const std::uint16_t type,
    const std::span<const std::uint8_t> value)
{
    const std::size_t start = aligned(bytes.size());
    const std::size_t length = sizeof(rtattr) + value.size();
    const std::size_t end = start + aligned(length);
    if (length > (std::numeric_limits<std::uint16_t>::max)() ||
        end > MaximumNetlinkMessageBytes) {
        return false;
    }
    bytes.resize(end, 0U);
    auto* attribute = reinterpret_cast<rtattr*>(bytes.data() + start);
    attribute->rta_type = type;
    attribute->rta_len = static_cast<std::uint16_t>(length);
    std::memcpy(
        bytes.data() + start + sizeof(rtattr), value.data(), value.size());
    reinterpret_cast<nlmsghdr*>(bytes.data())->nlmsg_len =
        static_cast<std::uint32_t>(end);
    return true;
}

template <typename Value>
[[nodiscard]] bool readValue(
    const std::span<const std::uint8_t> bytes, Value& value) noexcept
{
    if (bytes.size() != sizeof(Value)) {
        return false;
    }
    std::memcpy(&value, bytes.data(), sizeof(value));
    return true;
}

template <typename Callback>
[[nodiscard]] bool forEachAttribute(
    const std::span<const std::uint8_t> bytes, Callback callback)
{
    std::size_t offset = 0U;
    while (offset < bytes.size()) {
        if (bytes.size() - offset < sizeof(rtattr)) {
            return false;
        }
        const auto* attribute = reinterpret_cast<const rtattr*>(
            bytes.data() + offset);
        if (attribute->rta_len < sizeof(rtattr) ||
            attribute->rta_len > bytes.size() - offset) {
            return false;
        }
        const auto value = bytes.subspan(
            offset + sizeof(rtattr), attribute->rta_len - sizeof(rtattr));
        if (!callback(attribute->rta_type, value)) {
            return false;
        }
        offset += aligned(attribute->rta_len);
        if (offset > bytes.size()) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] std::optional<std::string> underlayInterface(
    const std::uint32_t index) noexcept
{
    if (index == 0U ||
        index > static_cast<std::uint32_t>(
            (std::numeric_limits<int>::max)())) {
        return std::nullopt;
    }
    std::array<char, IF_NAMESIZE> name{};
    if (if_indextoname(index, name.data()) == nullptr) {
        return std::nullopt;
    }
    const std::string result(name.data());
    if (!isCanonicalLinuxTunnelInterfaceName(result) ||
        isCanonicalLinuxManagedTunnelInterfaceName(result)) {
        return std::nullopt;
    }

    OwnedDescriptor control(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    if (!control) {
        return std::nullopt;
    }
    ifreq request{};
    std::memcpy(request.ifr_name, result.c_str(), result.size() + 1U);
    if (ioctl(control.get(), SIOCGIFFLAGS, &request) != 0 ||
        (request.ifr_flags & IFF_UP) == 0 ||
        (request.ifr_flags & IFF_LOOPBACK) != 0) {
        return std::nullopt;
    }
    if (ioctl(control.get(), SIOCGIFHWADDR, &request) != 0 ||
        request.ifr_hwaddr.sa_family == ARPHRD_NONE) {
        return std::nullopt;
    }
    return result;
}

class LinuxXrayBestRouteApi final : public ILinuxXrayBestRouteApi {
public:
    std::optional<LinuxXrayBestRoute> resolve(
        const WireGuardIpAddress& address) noexcept override
    {
        try {
            if (!isValidWireGuardEndpointAddress(address)) {
                return std::nullopt;
            }
            OwnedDescriptor socket(::socket(
                AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE));
            if (!socket) {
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
                return std::nullopt;
            }
            sockaddr_nl local{};
            local.nl_family = AF_NETLINK;
            if (bind(
                    socket.get(), reinterpret_cast<const sockaddr*>(&local),
                    sizeof(local)) != 0) {
                return std::nullopt;
            }

            const std::uint32_t sequence = nextSequence();
            rtmsg route{};
            route.rtm_family = nativeFamily(address.family);
            route.rtm_dst_len = static_cast<std::uint8_t>(
                familyBytes(address.family) * 8U);
            route.rtm_table = RT_TABLE_UNSPEC;
            route.rtm_type = RTN_UNICAST;
            std::vector<std::uint8_t> request(
                aligned(sizeof(nlmsghdr) + sizeof(route)), 0U);
            auto* header = reinterpret_cast<nlmsghdr*>(request.data());
            header->nlmsg_len = static_cast<std::uint32_t>(request.size());
            header->nlmsg_type = RTM_GETROUTE;
            header->nlmsg_flags = NLM_F_REQUEST;
            header->nlmsg_seq = sequence;
            std::memcpy(
                request.data() + sizeof(nlmsghdr), &route, sizeof(route));
            if (!appendAttribute(
                    request, RTA_DST,
                    std::span(address.bytes).first(familyBytes(address.family)))) {
                return std::nullopt;
            }
            sockaddr_nl kernel{};
            kernel.nl_family = AF_NETLINK;
            const ssize_t sent = sendto(
                socket.get(), request.data(), request.size(), 0,
                reinterpret_cast<const sockaddr*>(&kernel), sizeof(kernel));
            if (sent < 0 || static_cast<std::size_t>(sent) != request.size()) {
                return std::nullopt;
            }

            std::array<std::uint8_t, MaximumNetlinkMessageBytes> response{};
            sockaddr_nl sender{};
            iovec io{
                .iov_base = response.data(),
                .iov_len = response.size(),
            };
            msghdr message{
                .msg_name = &sender,
                .msg_namelen = sizeof(sender),
                .msg_iov = &io,
                .msg_iovlen = 1U,
                .msg_control = nullptr,
                .msg_controllen = 0U,
                .msg_flags = 0,
            };
            const ssize_t received = recvmsg(socket.get(), &message, 0);
            if (received <= 0 || (message.msg_flags & MSG_TRUNC) != 0 ||
                message.msg_namelen < sizeof(sockaddr_nl) ||
                sender.nl_family != AF_NETLINK || sender.nl_pid != 0U) {
                return std::nullopt;
            }
            std::size_t remaining = static_cast<std::size_t>(received);
            std::size_t offset = 0U;
            while (remaining >= sizeof(nlmsghdr)) {
                const auto* responseHeader =
                    reinterpret_cast<const nlmsghdr*>(response.data() + offset);
                if (responseHeader->nlmsg_len < sizeof(nlmsghdr) ||
                    responseHeader->nlmsg_len > remaining) {
                    return std::nullopt;
                }
                const std::size_t messageBytes = responseHeader->nlmsg_len;
                // recvmsg already authenticated the datagram as kernel-owned
                // through sockaddr_nl::nl_pid. Linux may echo this socket's
                // local netlink port ID in nlmsghdr::nlmsg_pid, so treating
                // that header field as another sender identity rejects valid
                // RTM_GETROUTE replies on production kernels.
                if (responseHeader->nlmsg_seq == sequence) {
                    if (responseHeader->nlmsg_type == NLMSG_ERROR ||
                        responseHeader->nlmsg_type != RTM_NEWROUTE ||
                        messageBytes < sizeof(nlmsghdr) + sizeof(rtmsg)) {
                        return std::nullopt;
                    }
                    const auto* observed = reinterpret_cast<const rtmsg*>(
                        response.data() + offset + sizeof(nlmsghdr));
                    if (observed->rtm_family != nativeFamily(address.family) ||
                        observed->rtm_type != RTN_UNICAST) {
                        return std::nullopt;
                    }
                    const std::size_t attributeOffset =
                        aligned(sizeof(nlmsghdr) + sizeof(rtmsg));
                    if (messageBytes < attributeOffset) {
                        return std::nullopt;
                    }
                    std::uint32_t interfaceIndex = 0U;
                    std::uint32_t metric = 0U;
                    bool haveInterface = false;
                    bool haveMetric = false;
                    const bool parsed = forEachAttribute(
                        std::span(
                            response.data() + offset + attributeOffset,
                            messageBytes - attributeOffset),
                        [&](const std::uint16_t type, const auto value) {
                            if (type == RTA_OIF) {
                                if (haveInterface ||
                                    !readValue(value, interfaceIndex)) {
                                    return false;
                                }
                                haveInterface = true;
                            } else if (type == RTA_PRIORITY) {
                                if (haveMetric || !readValue(value, metric)) {
                                    return false;
                                }
                                haveMetric = true;
                            } else if (type == RTA_MULTIPATH) {
                                return false;
                            }
                            return true;
                        });
                    const auto name = underlayInterface(interfaceIndex);
                    if (!parsed || !haveInterface || !name) {
                        return std::nullopt;
                    }
                    return LinuxXrayBestRoute{
                        .address = address,
                        .interfaceName = *name,
                        .interfaceIndex = interfaceIndex,
                        .effectiveMetric = metric,
                    };
                }
                const std::size_t consumed = aligned(messageBytes);
                if (consumed > remaining) {
                    return std::nullopt;
                }
                offset += consumed;
                remaining -= consumed;
            }
            return std::nullopt;
        } catch (...) {
            return std::nullopt;
        }
    }
};

#endif

} // namespace

LinuxXrayEndpointUnderlayApi::LinuxXrayEndpointUnderlayApi(
    std::shared_ptr<ILinuxXrayHostnameResolutionApi> hostnameResolver,
    std::shared_ptr<ILinuxXrayBestRouteApi> bestRoute)
    : hostnameResolver_(std::move(hostnameResolver))
    , bestRoute_(std::move(bestRoute))
{
    if (!hostnameResolver_ || !bestRoute_) {
        throw std::invalid_argument(
            "Linux Xray endpoint underlay requires both resolvers");
    }
}

std::optional<LinuxXrayEndpointUnderlay>
LinuxXrayEndpointUnderlayApi::resolve(
    const ProtocolEndpoint& endpoint) noexcept
{
    try {
        if (endpoint.address.port == 0U) {
            return std::nullopt;
        }
        std::vector<WireGuardIpAddress> addresses;
        if (endpoint.hostname.has_value()) {
            if (!isCanonicalWireGuardEndpointHostname(*endpoint.hostname)) {
                return std::nullopt;
            }
            auto resolved = hostnameResolver_->resolveFresh(*endpoint.hostname);
            if (!resolved || resolved->empty() ||
                resolved->size() > MaximumLinuxXrayEndpointAddresses) {
                return std::nullopt;
            }
            addresses = std::move(*resolved);
        } else if (isValidWireGuardEndpointAddress(endpoint.address.address)) {
            addresses.push_back(endpoint.address.address);
        } else {
            return std::nullopt;
        }
        if (std::ranges::any_of(
                addresses,
                [&](const WireGuardIpAddress& address) {
                    return !isValidWireGuardEndpointAddress(address) ||
                        std::ranges::count(addresses, address) != 1;
                })) {
            return std::nullopt;
        }

        std::vector<LinuxXrayBestRoute> routes;
        routes.reserve(addresses.size());
        for (const auto& address : addresses) {
            auto route = bestRoute_->resolve(address);
            if (route && validRoute(*route, address)) {
                routes.push_back(std::move(*route));
            }
        }
        if (routes.empty()) {
            return std::nullopt;
        }
        std::ranges::sort(
            routes, [](const auto& left, const auto& right) {
                if (left.effectiveMetric != right.effectiveMetric) {
                    return left.effectiveMetric < right.effectiveMetric;
                }
                if (left.address.family != right.address.family) {
                    return left.address.family < right.address.family;
                }
                if (left.address.bytes != right.address.bytes) {
                    return left.address.bytes < right.address.bytes;
                }
                return left.interfaceIndex < right.interfaceIndex;
            });
        return LinuxXrayEndpointUnderlay{
            .endpoint = {
                .address = routes.front().address,
                .port = endpoint.address.port,
            },
            .interfaceName = routes.front().interfaceName,
            .interfaceIndex = routes.front().interfaceIndex,
        };
    } catch (...) {
        return std::nullopt;
    }
}

#if defined(__linux__)
std::shared_ptr<ILinuxXrayBestRouteApi> makeLinuxXrayBestRouteApi()
{
    return std::make_shared<LinuxXrayBestRouteApi>();
}
#endif

} // namespace devour::agent
