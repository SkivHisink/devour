// Compile the production parser into this test translation unit so the
// synthetic wire fixtures exercise its private decoder and exact classifier.
// No kernel mutation, privileged process, or network connection is required.
#include "agent/linux/LinuxRouteNetlinkApi.cpp"

#include <iostream>
#include <stdexcept>

namespace {
using namespace devour::agent;

std::size_t cases = 0U;

void expect(const bool condition, const char* message)
{
    ++cases;
    if (!condition) throw std::runtime_error(message);
}

template <typename Value>
void appendAttribute(std::vector<std::uint8_t>& bytes,
                     const std::uint16_t type, const Value& value)
{
    const auto start = bytes.size();
    const auto length = sizeof(nlattr) + sizeof(Value);
    const auto padded = (length + 3U) & ~std::size_t{3U};
    bytes.resize(start + padded, 0U);
    const nlattr attribute{
        .nla_len = static_cast<std::uint16_t>(length), .nla_type = type};
    std::memcpy(bytes.data() + start, &attribute, sizeof(attribute));
    std::memcpy(bytes.data() + start + sizeof(attribute), &value, sizeof(value));
    const auto total = static_cast<std::uint32_t>(bytes.size());
    std::memcpy(bytes.data() + offsetof(nlmsghdr, nlmsg_len), &total, sizeof(total));
}

std::vector<std::uint8_t> dnsRule(
    const WireGuardAddressFamily family,
    const std::optional<std::uint16_t> mask = {},
    const std::optional<fib_rule_port_range> ports =
        fib_rule_port_range{.start = 53U, .end = 53U})
{
    std::vector<std::uint8_t> bytes(NLMSG_LENGTH(sizeof(fib_rule_hdr)), 0U);
    const nlmsghdr header{
        .nlmsg_len = static_cast<std::uint32_t>(bytes.size()),
        .nlmsg_type = RTM_NEWRULE, .nlmsg_flags = NLM_F_MULTI,
        .nlmsg_seq = 41U, .nlmsg_pid = 0U};
    const fib_rule_hdr rule{
        .family = static_cast<std::uint8_t>(
            family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6),
        .dst_len = 0U, .src_len = 0U, .tos = 0U,
        .table = RT_TABLE_MAIN, .res1 = 0U, .res2 = 0U,
        .action = FR_ACT_TO_TBL, .flags = FIB_RULE_INVERT};
    std::memcpy(bytes.data(), &header, sizeof(header));
    std::memcpy(bytes.data() + sizeof(header), &rule, sizeof(rule));
    appendAttribute(bytes, FRA_PRIORITY, std::uint32_t{
        family == WireGuardAddressFamily::Ipv4 ? 9002U : 9001U});
    appendAttribute(bytes, FRA_TABLE, std::uint32_t{RT_TABLE_MAIN});
    appendAttribute(bytes, FRA_SUPPRESS_PREFIXLEN, std::uint32_t{0U});
    if (ports) appendAttribute(bytes, FRA_DPORT_RANGE, *ports);
    if (mask) appendAttribute(bytes, FibRuleDestinationPortMaskAttribute, *mask);
    return bytes;
}

bool isDnsRule(const std::vector<std::uint8_t>& bytes,
               const WireGuardAddressFamily family)
{
    const auto parsed = parseHysteriaPolicyRule(bytes);
    if (!parsed || !isHysteriaDnsMain(*parsed, family)) return false;
    const auto expected = family == WireGuardAddressFamily::Ipv4
        ? HysteriaPolicyRuleKind::Ipv4DnsMain
        : HysteriaPolicyRuleKind::Ipv6DnsMain;
    return classifyHysteriaRule(*parsed) == expected;
}

void exactEncodingsAndMaskRefusals(const WireGuardAddressFamily family)
{
    const auto legacy = dnsRule(family);
    const auto parsed = parseHysteriaPolicyRule(legacy);
    expect(parsed && !parsed->destinationPortMask,
           "legacy singleton fixture unexpectedly acquired a mask");
    expect(isDnsRule(legacy, family), "legacy exact port 53 was rejected");
    expect(isDnsRule(dnsRule(family, std::uint16_t{65535U}), family),
           "full-mask exact port 53 was rejected");
    for (const std::uint16_t mask :
         std::array<std::uint16_t, 5U>{0U, 1U, 255U, 65280U, 65534U}) {
        expect(!isDnsRule(dnsRule(family, mask), family),
               "present zero or partial destination-port mask was accepted");
    }
    for (const fib_rule_port_range ports : {
            fib_rule_port_range{.start = 52U, .end = 53U},
            fib_rule_port_range{.start = 53U, .end = 54U},
            fib_rule_port_range{.start = 54U, .end = 54U},
            fib_rule_port_range{.start = 54U, .end = 53U}}) {
        for (const auto mask : {std::optional<std::uint16_t>{},
                               std::optional<std::uint16_t>{65535U}}) {
            expect(!isDnsRule(dnsRule(family, mask, ports), family),
                   "a wrong or nonsingleton port range was accepted");
        }
    }
    expect(!isDnsRule(dnsRule(family, {}, {}), family),
           "missing destination port was accepted");
    expect(!isDnsRule(dnsRule(family, std::uint16_t{65535U}, {}), family),
           "mask without destination port was accepted");
    const auto other = family == WireGuardAddressFamily::Ipv4
        ? WireGuardAddressFamily::Ipv6 : WireGuardAddressFamily::Ipv4;
    expect(!isDnsRule(legacy, other), "a different rule family was accepted");
}

void unrelatedSelectorsAndMalformedWireAreRefused(
    const WireGuardAddressFamily family)
{
    const auto canonical = parseHysteriaPolicyRule(dnsRule(family));
    if (!canonical) throw std::runtime_error("canonical rule did not decode");
    for (unsigned int mutation = 0U; mutation != 4U; ++mutation) {
        auto changed = *canonical;
        switch (mutation) {
        case 0U: ++changed.priority; break;
        case 1U: changed.table = RT_TABLE_DEFAULT; break;
        case 2U: changed.suppressPrefixLength = 1U; break;
        case 3U: changed.flags = 0U; break;
        }
        expect(!isHysteriaDnsMain(changed, family),
               "a changed priority, table, suppression, or invert flag was accepted");
    }
    for (const std::uint16_t type : std::array<std::uint16_t, 6U>{
            FRA_FWMARK, FRA_SRC, FRA_OIFNAME, FRA_SPORT_RANGE, FRA_UID_RANGE, 999U}) {
        auto bytes = dnsRule(family);
        appendAttribute(bytes, type, std::uint32_t{1U});
        expect(!parseHysteriaPolicyRule(bytes),
               "an extra unsupported selector or attribute was accepted");
    }
    for (const std::uint16_t type :
         std::array<std::uint16_t, 2U>{FRA_PRIORITY, FRA_DPORT_RANGE}) {
        auto bytes = dnsRule(family);
        if (type == FRA_DPORT_RANGE) {
            appendAttribute(bytes, type, fib_rule_port_range{.start = 53U, .end = 53U});
        } else {
            appendAttribute(bytes, type, std::uint32_t{0U});
        }
        expect(!parseHysteriaPolicyRule(bytes),
               "a duplicate singleton rule attribute was accepted");
    }
    auto duplicate = dnsRule(family, std::uint16_t{65535U});
    appendAttribute(duplicate, FibRuleDestinationPortMaskAttribute, std::uint16_t{65535U});
    expect(!parseHysteriaPolicyRule(duplicate), "duplicate destination mask was accepted");
    auto narrow = dnsRule(family);
    appendAttribute(narrow, FibRuleDestinationPortMaskAttribute, std::uint8_t{255U});
    expect(!parseHysteriaPolicyRule(narrow), "short destination mask was accepted");
    auto wide = dnsRule(family);
    appendAttribute(wide, FibRuleDestinationPortMaskAttribute, std::uint32_t{65535U});
    expect(!parseHysteriaPolicyRule(wide), "oversized destination mask was accepted");
    auto protocol = dnsRule(family);
    appendAttribute(protocol, FRA_IP_PROTO, std::uint8_t{IPPROTO_UDP});
    expect(!isDnsRule(protocol, family), "an unexpected IP protocol selector was accepted");
    auto jump = dnsRule(family);
    appendAttribute(jump, FRA_GOTO, std::uint32_t{9010U});
    expect(!isDnsRule(jump, family), "an unexpected goto selector was accepted");
    auto truncated = dnsRule(family);
    truncated.pop_back();
    expect(!parseHysteriaPolicyRule(truncated), "a truncated wire message was accepted");
    for (const auto member : {offsetof(fib_rule_hdr, src_len),
                              offsetof(fib_rule_hdr, dst_len),
                              offsetof(fib_rule_hdr, tos),
                              offsetof(fib_rule_hdr, action)}) {
        auto bytes = dnsRule(family);
        bytes[sizeof(nlmsghdr) + member] = 7U;
        expect(!isDnsRule(bytes, family), "a changed native rule header was accepted");
    }
}
std::vector<std::uint8_t> routeMessage(
    const WireGuardAddressFamily family, const std::uint8_t destinationLength,
    const std::uint8_t protocol, const std::uint8_t scope,
    const unsigned int flags, const std::uint32_t table,
    const std::uint32_t interfaceIndex)
{
    std::vector<std::uint8_t> bytes(NLMSG_LENGTH(sizeof(rtmsg)), 0U);
    const nlmsghdr header{
        .nlmsg_len = static_cast<std::uint32_t>(bytes.size()),
        .nlmsg_type = RTM_NEWROUTE, .nlmsg_flags = NLM_F_MULTI,
        .nlmsg_seq = 42U, .nlmsg_pid = 0U};
    rtmsg route{};
    route.rtm_family = static_cast<unsigned char>(
        family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6);
    route.rtm_dst_len = destinationLength;
    route.rtm_table = RT_TABLE_UNSPEC;
    route.rtm_protocol = protocol;
    route.rtm_scope = scope;
    route.rtm_type = RTN_UNICAST;
    route.rtm_flags = flags;
    std::memcpy(bytes.data(), &header, sizeof(header));
    std::memcpy(bytes.data() + sizeof(header), &route, sizeof(route));
    appendAttribute(bytes, RTA_TABLE, table);
    appendAttribute(bytes, RTA_OIF, interfaceIndex);
    if (destinationLength != 0U) {
        if (family == WireGuardAddressFamily::Ipv4) {
            appendAttribute(bytes, RTA_DST, std::array<std::uint8_t, 4U>{93U, 184U, 215U, 14U});
        } else {
            appendAttribute(bytes, RTA_DST, std::array<std::uint8_t, 16U>{
                0x26U, 0x06U, 0x28U, 0x00U, 0x02U, 0x20U, 0U, 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x10U});
        }
    }
    return bytes;
}

void kernelRouteExceptionsDoNotFailOwnedTableObservation(
    const WireGuardAddressFamily family)
{
    constexpr std::uint32_t Table = 51820U;
    constexpr std::uint32_t Interface = 4U;
    LinuxWireGuardNetworkPlan plan;
    plan.routingTable = Table;
    const auto scope = nativeRouteScope(family);
    const auto host = static_cast<std::uint8_t>(
        family == WireGuardAddressFamily::Ipv4 ? 32U : 128U);
    const auto owned = classifyOwnedRoute(
        routeMessage(family, 0U, RTPROT_STATIC, scope, 0U, Table, Interface), Interface, plan);
    expect(owned.verdict == OwnedRouteVerdict::Owned && owned.snapshot.table == Table &&
               owned.snapshot.interfaceIndex == Interface && owned.snapshot.destination.prefixLength == 0U,
           "the agent's own static default route was not observed");
    // The live l6r33 reply: an ICMP "fragmentation needed" exception, dumped
    // as a cloned host entry with protocol 0 and universe scope.
    const auto exception = classifyOwnedRoute(
        routeMessage(family, host, RTPROT_UNSPEC, RT_SCOPE_UNIVERSE, RTM_F_CLONED, Table, Interface),
        Interface, plan);
    expect(exception.verdict == OwnedRouteVerdict::Ignored,
           "a kernel PMTU exception failed the owned-table observation");
    const auto foreign = classifyOwnedRoute(
        routeMessage(family, host, RTPROT_UNSPEC, RT_SCOPE_UNIVERSE, 0U, Table, Interface),
        Interface, plan);
    expect(foreign.verdict == OwnedRouteVerdict::Rejected,
           "a non-cached foreign route in the owned table was accepted");
    const auto otherTable = classifyOwnedRoute(
        routeMessage(family, host, RTPROT_UNSPEC, RT_SCOPE_UNIVERSE, 0U, RT_TABLE_MAIN, 2U),
        Interface, plan);
    expect(otherTable.verdict == OwnedRouteVerdict::Ignored,
           "a route outside the owned table changed the observation");
    auto truncated = routeMessage(family, 0U, RTPROT_STATIC, scope, 0U, Table, Interface);
    truncated.resize(NLMSG_LENGTH(sizeof(rtmsg)) - 1U);
    expect(classifyOwnedRoute(truncated, Interface, plan).verdict == OwnedRouteVerdict::Malformed,
           "a truncated route message was accepted");
}
} // namespace

int main()
{
    try {
        for (const auto family : {WireGuardAddressFamily::Ipv4,
                                  WireGuardAddressFamily::Ipv6}) {
            exactEncodingsAndMaskRefusals(family);
            unrelatedSelectorsAndMalformedWireAreRefused(family);
            kernelRouteExceptionsDoNotFailOwnedTableObservation(family);
        }
    } catch (const std::exception& error) {
        std::cerr << "Linux Hysteria2 policy-rule test failed: " << error.what() << '\n';
        return 1;
    }
    std::cout << "Linux Hysteria2 policy-rule wire tests passed (" << cases << " checks)\n";
    return 0;
}
