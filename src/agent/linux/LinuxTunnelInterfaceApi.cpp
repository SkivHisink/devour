#include "agent/linux/LinuxTunnelInterfaceApi.h"
#include "agent/linux/LinuxWireGuardNetlinkApi.h"

#if defined(__linux__)

#include "agent/linux/LinuxNetworkOwnershipFile.h"
#include "agent/linux/LinuxRouteNetlinkApi.h"

#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <limits>
#include <span>
#include <utility>

namespace devour::agent {
namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
using namespace linux_ownership_detail;

[[nodiscard]] std::string linkIntent(const std::string_view alias)
{
    return receiptNameForLink("link-intent", alias);
}

[[nodiscard]] std::string linkIntentsForName(const std::string_view name)
{
    auto prefix = receiptPrefix("link-intent");
    if (!prefix.empty()) prefix.append(LinuxTunnelLinkAliasPrefix).append(name).append(1U, ':');
    return prefix;
}

[[nodiscard]] std::string linkReceipt(const LinuxOwnedLink& link)
{
    const auto prefix = receiptNameForLink("link", link.alias);
    return prefix.empty() ? std::string{} : prefix + '-' + std::to_string(link.index);
}

class Descriptor final {
public:
    explicit Descriptor(const int descriptor) noexcept : descriptor_(descriptor) {}
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    ~Descriptor() { if (descriptor_ >= 0) (void)close(descriptor_); }
    [[nodiscard]] int get() const noexcept { return descriptor_; }
    [[nodiscard]] explicit operator bool() const noexcept { return descriptor_ >= 0; }
private:
    int descriptor_;
};

struct LinkObservation {
    LinuxOwnedLink identity;
    std::uint32_t mtu{0U};
    std::uint32_t group{0U};
    bool up{false};
    std::uint64_t receiveBytes{0U};
    std::uint64_t transmitBytes{0U};
};

template <typename Handler>
[[nodiscard]] bool attributes(std::span<const std::uint8_t> remaining, Handler handler)
{
    while (!remaining.empty()) {
        rtattr attribute{};
        if (remaining.size() < sizeof(attribute)) return false;
        std::memcpy(&attribute, remaining.data(), sizeof(attribute));
        if (attribute.rta_len < sizeof(attribute) || RTA_ALIGN(attribute.rta_len) > remaining.size()) return false;
        if (!handler(attribute.rta_type & NLA_TYPE_MASK,
                remaining.subspan(sizeof(attribute), attribute.rta_len - sizeof(attribute)))) return false;
        remaining = remaining.subspan(RTA_ALIGN(attribute.rta_len));
    }
    return true;
}

[[nodiscard]] bool readString(const std::span<const std::uint8_t> value, std::string& result, bool& seen)
{
    if (std::exchange(seen, true) || value.empty() || value.back() != 0U ||
        std::ranges::find(value, 0U) != value.end() - 1) return false;
    result.assign(reinterpret_cast<const char*>(value.data()), value.size() - 1U);
    return true;
}

[[nodiscard]] std::optional<LinkObservation> parseLink(const std::span<const std::uint8_t> payload)
{
    ifinfomsg link{};
    if (payload.size() < sizeof(link)) return std::nullopt;
    std::memcpy(&link, payload.data(), sizeof(link));
    if (link.ifi_index <= 0) return std::nullopt;
    LinkObservation result;
    result.identity.index = static_cast<unsigned int>(link.ifi_index);
    result.up = (link.ifi_flags & IFF_UP) != 0U;
    bool seenName = false;
    bool seenAlias = false;
    bool seenKind = false;
    bool seenLinkInfo = false;
    bool haveStats64 = false;
    if (!attributes(payload.subspan(sizeof(link)), [&](const int type, const auto value) {
            switch (type) {
            case IFLA_IFNAME: return readString(value, result.identity.name, seenName);
            case IFLA_IFALIAS: return readString(value, result.identity.alias, seenAlias);
            case IFLA_LINKINFO:
                return !std::exchange(seenLinkInfo, true) && attributes(value, [&](const int kind, const auto info) {
                    return kind != IFLA_INFO_KIND || readString(info, result.identity.kind, seenKind);
                });
            case IFLA_MTU:
                if (value.size() != sizeof(result.mtu)) return false;
                std::memcpy(&result.mtu, value.data(), sizeof(result.mtu));
                break;
            case IFLA_GROUP:
                if (value.size() != sizeof(result.group)) return false;
                std::memcpy(&result.group, value.data(), sizeof(result.group));
                break;
            case IFLA_STATS64:
                if (value.size() < offsetof(rtnl_link_stats64, tx_bytes) + sizeof(std::uint64_t)) return false;
                std::memcpy(&result.receiveBytes, value.data() + offsetof(rtnl_link_stats64, rx_bytes),
                    sizeof(result.receiveBytes));
                std::memcpy(&result.transmitBytes, value.data() + offsetof(rtnl_link_stats64, tx_bytes),
                    sizeof(result.transmitBytes));
                haveStats64 = true;
                break;
            case IFLA_STATS:
                if (!haveStats64) {
                    rtnl_link_stats stats{};
                    if (value.size() < offsetof(rtnl_link_stats, tx_bytes) + sizeof(stats.tx_bytes)) return false;
                    std::memcpy(&stats, value.data(), std::min(value.size(), sizeof(stats)));
                    result.receiveBytes = stats.rx_bytes;
                    result.transmitBytes = stats.tx_bytes;
                }
                break;
            }
            return true;
        }) || result.identity.name.empty()) return std::nullopt;
    if (result.identity.kind == "tun" && link.ifi_type != ARPHRD_NONE) result.identity.kind = "tap";
    return result;
}

struct LinkRequest {
    nlmsghdr header{};
    ifinfomsg link{};
    std::array<std::uint8_t, 128U> extras{};

    LinkRequest(const std::uint16_t type, const std::uint16_t flags, const unsigned int index)
    {
        header.nlmsg_len = NLMSG_LENGTH(sizeof(link));
        header.nlmsg_type = type;
        header.nlmsg_flags = NLM_F_REQUEST | flags;
        header.nlmsg_seq = 1U; // Every transaction owns its own socket.
        link.ifi_family = AF_UNSPEC;
        link.ifi_index = static_cast<int>(index);
    }

    [[nodiscard]] bool append(const unsigned short type, const void* value, const std::size_t size)
    {
        const auto used = header.nlmsg_len - NLMSG_LENGTH(sizeof(link));
        const auto length = RTA_LENGTH(size);
        const auto padded = RTA_ALIGN(length);
        if (padded > extras.size() - used) return false;
        const rtattr attribute{.rta_len = static_cast<unsigned short>(length), .rta_type = type};
        std::memcpy(extras.data() + used, &attribute, sizeof(attribute));
        std::memcpy(extras.data() + used + sizeof(attribute), value, size);
        header.nlmsg_len += static_cast<std::uint32_t>(padded);
        return true;
    }

    [[nodiscard]] bool append(const unsigned short type, const std::string& value)
    {
        return append(type, value.c_str(), value.size() + 1U);
    }
};

static_assert(offsetof(LinkRequest, extras) == NLMSG_LENGTH(sizeof(ifinfomsg)));

// IFLA_AF_SPEC holds an address-family attribute, which in turn holds that
// family's address-generation mode. This leaves explicit IPv6 addresses enabled.
[[nodiscard]] bool disableGeneratedIpv6LinkLocal(LinkRequest& request)
{
    struct Ipv6AddressGeneration {
        rtattr family{RTA_LENGTH(RTA_SPACE(1U)), AF_INET6 | NLA_F_NESTED};
        rtattr mode{RTA_LENGTH(1U), IFLA_INET6_ADDR_GEN_MODE};
        std::array<std::uint8_t, RTA_ALIGN(1U)> value{IN6_ADDR_GEN_MODE_NONE};
    } generation;
    static_assert(sizeof(generation) == RTA_LENGTH(RTA_SPACE(1U)));
    return request.append(IFLA_AF_SPEC | NLA_F_NESTED, &generation, sizeof(generation));
}

template <typename Read>
[[nodiscard]] bool exchange(const LinkRequest& request, const Clock::time_point deadline, Read read)
{
    if (Clock::now() >= deadline) return false;
    const Descriptor socketFd(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE));
    const sockaddr_nl kernel{.nl_family = AF_NETLINK, .nl_pad = 0U, .nl_pid = 0U, .nl_groups = 0U};
    if (!socketFd || sendto(socketFd.get(), &request, request.header.nlmsg_len, 0,
            reinterpret_cast<const sockaddr*>(&kernel), sizeof(kernel)) != request.header.nlmsg_len) return false;

    const bool dump = (request.header.nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP;
    const bool ack = (request.header.nlmsg_flags & NLM_F_ACK) != 0U;
    std::array<std::uint8_t, 64U * 1024U> buffer{};
    for (std::size_t datagram = 0; datagram != 128U; ++datagram) {
        const auto remaining = deadline - Clock::now();
        if (remaining <= Clock::duration::zero()) return false;
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>((std::min)(remaining, Clock::duration(2s)));
        pollfd fd{socketFd.get(), POLLIN, 0};
        const int readable = poll(&fd, 1U, static_cast<int>(wait.count()));
        if (readable < 0 && errno == EINTR) continue;
        if (readable <= 0 || (fd.revents & POLLIN) == 0) return false;
        sockaddr_nl sender{};
        socklen_t senderSize = sizeof(sender);
        const auto received = recvfrom(socketFd.get(), buffer.data(), buffer.size(), MSG_TRUNC,
            reinterpret_cast<sockaddr*>(&sender), &senderSize);
        if (received < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (received <= 0 || static_cast<std::size_t>(received) > buffer.size() ||
            senderSize != sizeof(sender) || sender.nl_family != AF_NETLINK || sender.nl_pid != 0U) return false;
        auto bytes = std::span<const std::uint8_t>(buffer).first(static_cast<std::size_t>(received));
        while (!bytes.empty()) {
            nlmsghdr reply{};
            if (bytes.size() < sizeof(reply)) return false;
            std::memcpy(&reply, bytes.data(), sizeof(reply));
            if (reply.nlmsg_len < sizeof(reply) || reply.nlmsg_len > bytes.size() ||
                NLMSG_ALIGN(reply.nlmsg_len) > bytes.size() ||
                reply.nlmsg_seq != request.header.nlmsg_seq || (reply.nlmsg_flags & NLM_F_DUMP_INTR) != 0U)
                return false;
            const auto payload = bytes.subspan(sizeof(reply), reply.nlmsg_len - sizeof(reply));
            if (reply.nlmsg_type == NLMSG_DONE) {
                int error = -1;
                if (payload.size() < sizeof(error)) return false;
                std::memcpy(&error, payload.data(), sizeof(error));
                return dump && error == 0;
            }
            if (reply.nlmsg_type == NLMSG_ERROR) {
                nlmsgerr error{};
                if (payload.size() < sizeof(error)) return false;
                std::memcpy(&error, payload.data(), sizeof(error));
                return ack && (error.error == 0 ||
                    (request.header.nlmsg_type == RTM_DELLINK && error.error == -ENODEV));
            }
            if (reply.nlmsg_type != RTM_NEWLINK || !read(payload)) return false;
            if (!dump) return !ack;
            bytes = bytes.subspan(NLMSG_ALIGN(reply.nlmsg_len));
        }
    }
    return false;
}

[[nodiscard]] std::optional<LinkObservation> queryLink(const unsigned int index, const Clock::time_point deadline)
{
    if (index == 0U || index > static_cast<unsigned int>((std::numeric_limits<int>::max)())) return std::nullopt;
    std::optional<LinkObservation> link;
    const bool complete = exchange(LinkRequest(RTM_GETLINK, 0U, index), deadline, [&](const auto payload) {
        link = parseLink(payload);
        return link && link->identity.index == index;
    });
    return complete ? std::move(link) : std::nullopt;
}

[[nodiscard]] bool couldBeStagedWireGuard(const LinuxOwnedLink& link)
{
    return link.alias.empty() && link.kind == "wireguard" && expectedLinuxTunnelLinkKind(link.name) == link.kind;
}

[[nodiscard]] std::optional<std::string> stagedWireGuardAlias(const LinkObservation& live,
    const std::vector<std::string>& intents)
{
    if (!couldBeStagedWireGuard(live.identity) || live.up || live.group == 0U) return std::nullopt;
    const auto prefix = linkIntentsForName(live.identity.name);
    const auto entryPrefix = receiptPrefix("link-intent");
    if (prefix.empty() || entryPrefix.empty()) return std::nullopt;
    std::optional<std::string> alias;
    for (const auto& intent : intents) {
        if (!intent.starts_with(prefix)) continue;
        auto candidate = live.identity;
        candidate.alias = intent.substr(entryPrefix.size());
        if (!candidate.owned() || linuxWireGuardCreationGroup(candidate.alias) != live.group) continue;
        if (alias) return std::nullopt;
        alias = std::move(candidate.alias);
    }
    return alias;
}

[[nodiscard]] std::optional<std::string> recordedLinkAlias(const LinuxOwnedLink& link,
    const Clock::time_point deadline)
{
    if (link.owned() && (hasReceipt(linkIntent(link.alias)) || hasReceipt(linkReceipt(link)))) return link.alias;
    if (!couldBeStagedWireGuard(link)) return std::nullopt;
    const auto live = queryLink(link.index, deadline);
    if (!live || live->identity != link) return std::nullopt;
    const auto intents = listReceipts(linkIntentsForName(link.name));
    return intents ? stagedWireGuardAlias(*live, *intents) : std::nullopt;
}

class LinuxTunnelInterfaceApi final : public ILinuxTunnelInterfaceApi {
public:
    [[nodiscard]] std::optional<LinuxTunnelInterfaceSnapshot> observe(
        const std::string& interfaceName) noexcept override try
    {
        if (expectedLinuxTunnelLinkKind(interfaceName) != "tun") return std::nullopt;
        const auto link = queryLink(if_nametoindex(interfaceName.c_str()), Clock::now() + 2s);
        if (!link || link->identity.name != interfaceName || !hasLinuxTunnelLinkReceipt(link->identity) ||
            link->mtu > 65535U)
            return std::nullopt;
        return LinuxTunnelInterfaceSnapshot{
            .interfaceName = interfaceName,
            .interfaceIndex = link->identity.index,
            .mtu = static_cast<std::uint16_t>(link->mtu),
            .up = link->up,
            .receiveBytes = link->receiveBytes,
            .transmitBytes = link->transmitBytes,
        };
    } catch (...) { return std::nullopt; }

    [[nodiscard]] bool remove(const std::string& interfaceName) noexcept override
    {
        return expectedLinuxTunnelLinkKind(interfaceName) == "tun" && removeLinuxOwnedTunnelLink(interfaceName);
    }
};

} // namespace

std::optional<std::string> recordLinuxTunnelLinkIntent(const std::string_view name) noexcept try
{
    if (expectedLinuxTunnelLinkKind(name).empty()) return std::nullopt;
    std::array<std::uint8_t, LinuxTunnelLinkNonceLength / 2U> random{};
    if (getrandom(random.data(), random.size(), GRND_NONBLOCK) != static_cast<ssize_t>(random.size()))
        return std::nullopt;
    std::string result(LinuxTunnelLinkAliasPrefix);
    result.append(name).append(1U, ':');
    constexpr std::string_view digits = "0123456789abcdef";
    for (const auto byte : random) {
        result.push_back(digits[byte >> 4U]);
        result.push_back(digits[byte & 0x0fU]);
    }
    if (expectedLinuxTunnelLinkKind(name) == "wireguard") {
        const auto intents = listReceipts(linkIntentsForName(name));
        if (!intents || std::ranges::any_of(*intents, [&](const auto& intent) {
                return linuxWireGuardCreationGroup(result) == linuxWireGuardCreationGroup(intent);
            })) return std::nullopt;
    }
    return recordIntent(linkIntent(result)) ? std::optional(std::move(result)) : std::nullopt;
} catch (...) { return std::nullopt; }

std::uint32_t linuxWireGuardCreationGroup(const std::string_view alias) noexcept
{
    if (alias.size() < 8U) return 0U;
    std::uint32_t value = 0U;
    const auto begin = alias.data() + alias.size() - 8U;
    const auto end = alias.data() + alias.size();
    const auto parsed = std::from_chars(begin, end, value, 16);
    return parsed.ec == std::errc{} && parsed.ptr == end ? value | 0x80000000U : 0U;
}

bool publishLinuxWireGuardLinkAlias(const std::string& name, const std::string& alias) noexcept try
{
    const auto deadline = Clock::now() + 2s;
    const auto live = queryLink(if_nametoindex(name.c_str()), deadline);
    if (!live || live->identity.name != name || recordedLinkAlias(live->identity, deadline) != alias) return false;
    LinkRequest publish(RTM_NEWLINK, NLM_F_ACK, live->identity.index);
    if (!publish.append(IFLA_IFALIAS, alias) ||
        !exchange(publish, deadline, [](const auto) { return false; })) return false;
    const auto marked = queryLink(live->identity.index, deadline);
    if (!marked || marked->identity.name != name || marked->identity.alias != alias) return false;
    // The alias must already be installed before dropping the creation marker.
    LinkRequest resetGroup(RTM_NEWLINK, NLM_F_ACK, live->identity.index);
    const std::uint32_t defaultGroup = 0U;
    return resetGroup.append(IFLA_GROUP, &defaultGroup, sizeof(defaultGroup)) &&
        exchange(resetGroup, deadline, [](const auto) { return false; }) && finalizeLinuxTunnelLink(marked->identity);
} catch (...) { return false; }

bool hasLinuxTunnelLinkReceipt(const LinuxOwnedLink& link, const Clock::time_point deadline) noexcept try
{
    return recordedLinkAlias(link, deadline).has_value();
} catch (...) { return false; }

bool finalizeLinuxTunnelLink(const LinuxOwnedLink& link) noexcept try
{
    return link.owned() && finalizeReceipt(linkIntent(link.alias), linkReceipt(link));
} catch (...) { return false; }

bool clearAbsentLinuxTunnelLinkIntents(const std::vector<LinuxOwnedLink>& links,
    const Clock::time_point deadline, const std::string_view name) noexcept try
{
    const auto prefix = name.empty() ? receiptPrefix("link-intent") : linkIntentsForName(name);
    const auto intents = listReceipts(prefix);
    if (!intents) return false;
    std::vector<std::string> present;
    for (const auto& link : links) {
        if (!name.empty() && link.name != name) continue;
        if (link.owned()) present.push_back(linkIntent(link.alias));
        else if (!intents->empty() && couldBeStagedWireGuard(link)) {
            const auto live = queryLink(link.index, deadline);
            if (!live || live->identity != link) return false;
            if (const auto alias = stagedWireGuardAlias(*live, *intents)) present.push_back(linkIntent(*alias));
        }
    }
    bool complete = true;
    for (const auto& intent : *intents) {
        if (std::ranges::find(present, intent) == present.end()) complete = forgetReceipt(intent) && complete;
    }
    return complete;
} catch (...) { return false; }

std::optional<std::vector<LinuxOwnedLink>> inspectLinuxTunnelLinks(const Clock::time_point deadline) noexcept try
{
    std::vector<LinuxOwnedLink> links;
    const bool complete = exchange(LinkRequest(RTM_GETLINK, NLM_F_DUMP, 0U), deadline, [&](const auto payload) {
        auto link = parseLink(payload);
        if (!link) return false;
        if (!expectedLinuxTunnelLinkKind(link->identity.name).empty()) links.push_back(std::move(link->identity));
        return true;
    });
    return complete ? std::optional(std::move(links)) : std::nullopt;
} catch (...) { return std::nullopt; }

std::optional<LinuxOwnedLink> findLinuxOwnedTunnelLink(const std::string_view name,
    const Clock::time_point deadline) noexcept try
{
    const std::string lookup(name);
    auto link = queryLink(if_nametoindex(lookup.c_str()), deadline);
    if (!link || link->identity.name != name || !link->identity.owned() ||
        !hasLinuxTunnelLinkReceipt(link->identity, deadline)) return std::nullopt;
    return std::move(link->identity);
} catch (...) { return std::nullopt; }

static LinuxLinkDnsPreservationCheck dnsPreservationCheck;

void setLinuxLinkDnsPreservationCheck(LinuxLinkDnsPreservationCheck check)
{
    dnsPreservationCheck = std::move(check);
}

[[nodiscard]] static bool removeTunnelLink(const LinuxOwnedLink& observed, const Clock::time_point deadline,
    const LinuxLinkDnsPreservationCheck& checkDns, bool& retained,
    const std::span<const WireGuardIpPrefix> engineAddresses) noexcept try
{
    const auto alias = recordedLinkAlias(observed, deadline);
    if (!alias) {
        std::fprintf(stderr, "Devour retained link %s: no matching creation record\n", observed.name.c_str());
        return false;
    }
    bool foreignWireGuard = false;
    const bool credentialsRetired = retireLinuxWireGuardConfiguration(observed, deadline, &foreignWireGuard);
    bool foreignDns = false;
    const bool dnsVerified = checkDns && checkDns(observed, deadline, &foreignDns);
    if (!dnsVerified) {
        std::fprintf(stderr, "Devour retained link %s: resolved cleanup is unverified\n", observed.name.c_str());
    }
    const auto dependencies = linuxTunnelLinkDependencies(observed, deadline, engineAddresses);
    if (foreignWireGuard || !credentialsRetired || !dnsVerified || foreignDns ||
        dependencies != LinuxLinkDependencies::OwnedOnly) {
        const bool addressesRetired = retireLinuxOwnedLinkAddresses(observed, deadline, engineAddresses);
        retained = credentialsRetired && addressesRetired && dnsVerified &&
            dependencies != LinuxLinkDependencies::Unverified;
        if (retained) std::fprintf(stderr, "Devour kept foreign state on link %s\n", observed.name.c_str());
        return false;
    }
    const auto current = queryLink(observed.index, deadline);
    if (!current || current->identity != observed || recordedLinkAlias(current->identity, deadline) != alias ||
        !exchange(LinkRequest(RTM_DELLINK, NLM_F_ACK, observed.index), deadline, [](const auto) { return false; }))
        return false;
    if (observed.owned()) {
        forgetLinuxLinkAddressReceipts(observed);
        forgetReceipt(receiptNameForLink("dns-default", observed.alias));
        if (!forgetReceipt(linkReceipt(observed))) return false;
    }
    return forgetReceipt(linkIntent(*alias));
} catch (...) { return false; }

bool removeLinuxOwnedTunnelLink(const LinuxOwnedLink& observed, const Clock::time_point deadline,
    const LinuxLinkDnsPreservationCheck& checkDns, bool* retainedForeign,
    const std::span<const WireGuardIpPrefix> engineAddresses) noexcept
{
    bool retained = false;
    const auto removed = removeTunnelLink(observed, deadline, checkDns, retained, engineAddresses);
    if (retainedForeign) *retainedForeign = retained;
    return removed;
}

bool removeLinuxOwnedTunnelLink(const std::string_view name, const Clock::time_point deadline) noexcept
{
    if (expectedLinuxTunnelLinkKind(name).empty()) return false;
    const auto links = inspectLinuxTunnelLinks(deadline);
    if (!links) return false;
    if (!clearAbsentLinuxTunnelLinkIntents(*links, deadline, name) || !clearAbsentLinuxAddressIntents(*links, deadline, name))
        return false;
    const auto candidate = std::ranges::find(*links, name, &LinuxOwnedLink::name);
    if (candidate == links->end()) return true;
    if (!hasLinuxTunnelLinkReceipt(*candidate, deadline)) {
        std::fprintf(stderr, "Devour retained link %s: no matching creation record\n", candidate->name.c_str());
        return true;
    }
    bool retained = false;
    // An ordinary Stop can release protection after its own resources have
    // retired even when an independently configured link must remain.
    if (!removeTunnelLink(*candidate, deadline, dnsPreservationCheck, retained, {})) return retained;
    const auto remaining = inspectLinuxTunnelLinks(deadline);
    return remaining && std::ranges::find(*remaining, name, &LinuxOwnedLink::name) == remaining->end();
}

std::optional<LinuxOwnedLink> createLinuxOwnedTun(const std::string_view name) noexcept try
{
    if (expectedLinuxTunnelLinkKind(name) != "tun") return std::nullopt;
    const std::string target(name);
    if (if_nametoindex(target.c_str()) != 0U) return std::nullopt;
    const auto alias = recordLinuxTunnelLinkIntent(name);
    if (!alias) return std::nullopt;
    const Descriptor tun(open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NOFOLLOW));
    if (!tun) return std::nullopt;
    const auto deadline = Clock::now() + 2s;
    // Create exclusively under a random temporary name while the open queue
    // owns its lifetime. Publish the marker and final name before persisting.
    const std::string temporary = "dvt" + alias->substr(alias->size() - 12U);
    ifreq request{};
    std::memcpy(request.ifr_name, temporary.c_str(), temporary.size() + 1U);
    const bool vnetHeader = name == "rbaw0" || name == "DevourHy2";
    request.ifr_flags = static_cast<short>(IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL |
        (vnetHeader ? IFF_VNET_HDR : 0));
    if (ioctl(tun.get(), TUNSETIFF, &request) != 0) return std::nullopt;
    const unsigned int index = if_nametoindex(temporary.c_str());
    const auto created = queryLink(index, deadline);
    if (!created || created->identity.name != temporary || created->identity.kind != "tun" ||
        !created->identity.alias.empty()) return std::nullopt;
    LinkRequest publish(RTM_NEWLINK, NLM_F_ACK, index);
    if (!publish.append(IFLA_IFALIAS, *alias) || !publish.append(IFLA_IFNAME, target) ||
        (name == "DevourHy2" && !disableGeneratedIpv6LinkLocal(publish)) ||
        !exchange(publish, deadline, [](const auto) { return false; })) return std::nullopt;
    auto published = queryLink(index, deadline);
    if (!published || published->identity.name != target || published->identity.alias != *alias ||
        !published->identity.owned() || ioctl(tun.get(), TUNSETPERSIST, 1) != 0 ||
        !finalizeLinuxTunnelLink(published->identity)) return std::nullopt;
    return std::move(published->identity);
} catch (...) { return std::nullopt; }

std::shared_ptr<ILinuxTunnelInterfaceApi> makeLinuxTunnelInterfaceApi()
{
    return std::make_shared<LinuxTunnelInterfaceApi>();
}

} // namespace devour::agent

#endif
