#include "agent/linux/LinuxTunnelInterfaceApi.h"

#if defined(__linux__)

#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <utility>

namespace devour::agent {
namespace {

class Socket final {
public:
    explicit Socket(const int descriptor = -1) noexcept
        : descriptor_(descriptor)
    {
    }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept
        : descriptor_(std::exchange(other.descriptor_, -1))
    {
    }
    ~Socket()
    {
        if (descriptor_ >= 0) {
            (void)close(descriptor_);
        }
    }
    [[nodiscard]] int get() const noexcept { return descriptor_; }
    [[nodiscard]] explicit operator bool() const noexcept
    {
        return descriptor_ >= 0;
    }

private:
    int descriptor_{-1};
};

struct LinkObservation {
    unsigned short hardwareType{0U};
    std::uint64_t receiveBytes{0U};
    std::uint64_t transmitBytes{0U};
};

[[nodiscard]] std::optional<Socket> routeSocket() noexcept
{
    Socket socketDescriptor(socket(
        AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE));
    sockaddr_nl address{};
    address.nl_family = AF_NETLINK;
    if (!socketDescriptor ||
        bind(
            socketDescriptor.get(),
            reinterpret_cast<const sockaddr*>(&address), sizeof(address)) !=
            0) {
        return std::nullopt;
    }
    return std::optional<Socket>(std::move(socketDescriptor));
}

[[nodiscard]] std::optional<LinkObservation> queryLink(
    const unsigned int index) noexcept
{
    auto socketDescriptor = routeSocket();
    if (!socketDescriptor || index == 0U) {
        return std::nullopt;
    }
    struct Request {
        nlmsghdr header;
        ifinfomsg message;
    } request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(ifinfomsg));
    request.header.nlmsg_type = RTM_GETLINK;
    request.header.nlmsg_flags = NLM_F_REQUEST;
    request.header.nlmsg_seq = 1U;
    request.message.ifi_family = AF_UNSPEC;
    request.message.ifi_index = static_cast<int>(index);
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (sendto(
            socketDescriptor->get(), &request, request.header.nlmsg_len, 0,
            reinterpret_cast<const sockaddr*>(&kernel), sizeof(kernel)) < 0) {
        return std::nullopt;
    }

    std::array<std::uint8_t, 64U * 1024U> buffer{};
    for (;;) {
        const ssize_t received = recv(
            socketDescriptor->get(), buffer.data(), buffer.size(), 0);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received <= 0) {
            return std::nullopt;
        }
        std::size_t remaining = static_cast<std::size_t>(received);
        const std::uint8_t* cursor = buffer.data();
        while (remaining >= sizeof(nlmsghdr)) {
            const auto* header =
                reinterpret_cast<const nlmsghdr*>(cursor);
            if (header->nlmsg_len < sizeof(nlmsghdr) ||
                header->nlmsg_len > remaining) {
                return std::nullopt;
            }
            const std::size_t messageBytes =
                NLMSG_ALIGN(static_cast<std::size_t>(header->nlmsg_len));
            if (header->nlmsg_seq != 1U) {
                if (messageBytes > remaining) {
                    return std::nullopt;
                }
                cursor += messageBytes;
                remaining -= messageBytes;
                continue;
            }
            if (header->nlmsg_type == NLMSG_ERROR) {
                return std::nullopt;
            }
            if (header->nlmsg_type != RTM_NEWLINK ||
                header->nlmsg_len < NLMSG_LENGTH(sizeof(ifinfomsg))) {
                return std::nullopt;
            }
            const auto* information = reinterpret_cast<const ifinfomsg*>(
                NLMSG_DATA(header));
            if (information->ifi_index != static_cast<int>(index)) {
                return std::nullopt;
            }
            LinkObservation observation{
                .hardwareType = information->ifi_type,
            };
            std::size_t attributesBytes = header->nlmsg_len -
                NLMSG_LENGTH(sizeof(ifinfomsg));
            const std::uint8_t* attributeCursor =
                reinterpret_cast<const std::uint8_t*>(
                    IFLA_RTA(information));
            while (attributesBytes >= sizeof(rtattr)) {
                const auto* attribute =
                    reinterpret_cast<const rtattr*>(attributeCursor);
                if (attribute->rta_len < sizeof(rtattr) ||
                    attribute->rta_len > attributesBytes) {
                    return std::nullopt;
                }
                const std::size_t payloadBytes =
                    attribute->rta_len - RTA_LENGTH(0U);
                if (attribute->rta_type == IFLA_STATS64 &&
                    payloadBytes >= sizeof(rtnl_link_stats64)) {
                    const auto* statistics =
                        reinterpret_cast<const rtnl_link_stats64*>(
                            RTA_DATA(attribute));
                    observation.receiveBytes = statistics->rx_bytes;
                    observation.transmitBytes = statistics->tx_bytes;
                } else if (attribute->rta_type == IFLA_STATS &&
                           payloadBytes >= sizeof(rtnl_link_stats)) {
                    const auto* statistics =
                        reinterpret_cast<const rtnl_link_stats*>(
                            RTA_DATA(attribute));
                    observation.receiveBytes = statistics->rx_bytes;
                    observation.transmitBytes = statistics->tx_bytes;
                }
                const std::size_t attributeBytes =
                    RTA_ALIGN(static_cast<std::size_t>(attribute->rta_len));
                if (attributeBytes > attributesBytes) {
                    return std::nullopt;
                }
                attributeCursor += attributeBytes;
                attributesBytes -= attributeBytes;
            }
            return observation;
        }
    }
}

[[nodiscard]] bool deleteLink(const unsigned int index) noexcept
{
    auto socketDescriptor = routeSocket();
    if (!socketDescriptor || index == 0U) {
        return false;
    }
    struct Request {
        nlmsghdr header;
        ifinfomsg message;
    } request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(ifinfomsg));
    request.header.nlmsg_type = RTM_DELLINK;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    request.header.nlmsg_seq = 2U;
    request.message.ifi_family = AF_UNSPEC;
    request.message.ifi_index = static_cast<int>(index);
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (sendto(
            socketDescriptor->get(), &request, request.header.nlmsg_len, 0,
            reinterpret_cast<const sockaddr*>(&kernel), sizeof(kernel)) < 0) {
        return false;
    }
    std::array<std::uint8_t, 4096U> buffer{};
    for (;;) {
        const ssize_t received = recv(
            socketDescriptor->get(), buffer.data(), buffer.size(), 0);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received <= 0) {
            return false;
        }
        std::size_t remaining = static_cast<std::size_t>(received);
        const std::uint8_t* cursor = buffer.data();
        while (remaining >= sizeof(nlmsghdr)) {
            const auto* header =
                reinterpret_cast<const nlmsghdr*>(cursor);
            if (header->nlmsg_len < sizeof(nlmsghdr) ||
                header->nlmsg_len > remaining) {
                return false;
            }
            if (header->nlmsg_seq != 2U ||
                header->nlmsg_type != NLMSG_ERROR ||
                header->nlmsg_len < NLMSG_LENGTH(sizeof(nlmsgerr))) {
                const std::size_t messageBytes =
                    NLMSG_ALIGN(static_cast<std::size_t>(header->nlmsg_len));
                if (messageBytes > remaining) {
                    return false;
                }
                cursor += messageBytes;
                remaining -= messageBytes;
                continue;
            }
            const auto* error = reinterpret_cast<const nlmsgerr*>(
                NLMSG_DATA(header));
            return error->error == 0 || error->error == -ENODEV;
        }
    }
}

class LinuxTunnelInterfaceApi final : public ILinuxTunnelInterfaceApi {
public:
    std::optional<LinuxTunnelInterfaceSnapshot> observe(
        const std::string& interfaceName) noexcept override
    {
        if (!isCanonicalLinuxTunnelInterfaceName(interfaceName)) {
            return std::nullopt;
        }
        const unsigned int index = if_nametoindex(interfaceName.c_str());
        if (index == 0U) {
            return std::nullopt;
        }
        Socket control(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
        if (!control) {
            return std::nullopt;
        }
        ifreq request{};
        std::memcpy(
            request.ifr_name, interfaceName.c_str(), interfaceName.size());
        if (ioctl(control.get(), SIOCGIFFLAGS, &request) != 0) {
            return std::nullopt;
        }
        const bool up = (request.ifr_flags & IFF_UP) != 0;
        std::memset(&request, 0, sizeof(request));
        std::memcpy(
            request.ifr_name, interfaceName.c_str(), interfaceName.size());
        if (ioctl(control.get(), SIOCGIFMTU, &request) != 0 ||
            request.ifr_mtu < 0 || request.ifr_mtu > 65535) {
            return std::nullopt;
        }
        const auto link = queryLink(index);
        if (!link || link->hardwareType != ARPHRD_NONE) {
            return std::nullopt;
        }
        return LinuxTunnelInterfaceSnapshot{
            .interfaceName = interfaceName,
            .interfaceIndex = index,
            .mtu = static_cast<std::uint16_t>(request.ifr_mtu),
            .up = up,
            .receiveBytes = link->receiveBytes,
            .transmitBytes = link->transmitBytes,
        };
    }

    bool remove(const std::string& interfaceName) noexcept override
    {
        if (!isCanonicalLinuxTunnelInterfaceName(interfaceName)) {
            return false;
        }
        const unsigned int index = if_nametoindex(interfaceName.c_str());
        if (index == 0U) {
            return true;
        }
        const auto link = queryLink(index);
        if (!link || link->hardwareType != ARPHRD_NONE) {
            return false;
        }
        return deleteLink(index) && if_nametoindex(interfaceName.c_str()) == 0U;
    }
};

} // namespace

std::shared_ptr<ILinuxTunnelInterfaceApi> makeLinuxTunnelInterfaceApi()
{
    return std::make_shared<LinuxTunnelInterfaceApi>();
}

} // namespace devour::agent

#endif
