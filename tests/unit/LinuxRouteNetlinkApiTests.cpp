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
        routeMessage(family, 0U, DevourRoutingProtocol, scope, 0U, Table, Interface), Interface, plan);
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
    auto truncated = routeMessage(family, 0U, DevourRoutingProtocol, scope, 0U, Table, Interface);
    truncated.resize(NLMSG_LENGTH(sizeof(rtmsg)) - 1U);
    expect(classifyOwnedRoute(truncated, Interface, plan).verdict == OwnedRouteVerdict::Malformed,
           "a truncated route message was accepted");
}

void retirementUsesOnlyExactKernelReceipts()
{
    auto ownedRoute = routeMessage(WireGuardAddressFamily::Ipv4, 0U, DevourRoutingProtocol,
        RT_SCOPE_LINK, 0U, 51820U, 4U);
    const auto routeAfterCarrierLoss = routeMessage(WireGuardAddressFamily::Ipv4, 0U, DevourRoutingProtocol,
        RT_SCOPE_LINK, RTNH_F_LINKDOWN, 51820U, 4U);
    auto foreignRoute = routeMessage(WireGuardAddressFamily::Ipv4, 0U, RTPROT_STATIC,
        RT_SCOPE_LINK, 0U, 51820U, 5U);
    auto foreignRule = dnsRule(WireGuardAddressFamily::Ipv4);
    auto ownedRule = foreignRule;
    appendAttribute(ownedRule, FRA_PROTOCOL, DevourRoutingProtocol);

    RoutingReceipts receipts{ownedRoute, ownedRule};
    std::vector<RoutingObject> state{
        *routingObject(foreignRule), *routingObject(ownedRule),
        *routingObject(foreignRoute), *routingObject(routeAfterCarrierLoss),
    };
    bool failInventory = true;
    const auto inventory = [&](std::uint16_t type) -> std::optional<std::vector<RoutingObject>> {
        if (failInventory) return std::nullopt;
        std::vector<RoutingObject> selected;
        for (const auto& item : state) if (item.type == type) selected.push_back(item);
        return selected;
    };
    const auto remove = [&](const RoutingObject& record) {
        return std::erase_if(state, [&](const auto& item) { return item.tuple == record.tuple; }) == 1U;
    };
    const auto persist = [&](const RoutingReceipts& remaining, const auto&) {
        receipts = remaining;
        return true;
    };
    expect(!retireRoutingReceipts(receipts, inventory, remove, persist) &&
        state.size() == 4U && receipts.size() == 2U, "failed inventory launched a blind delete");

    failInventory = false;
    unsigned int failedWrites = 0;
    const auto previousState = state;
    expect(retireRoutingReceipts(receipts, inventory, remove, [&](const auto&, const auto&) {
        ++failedWrites;
        return false;
    }) && state.size() == 2U && failedWrites == 2U && receipts.size() == 2U,
        "persistent ledger write failure interrupted in-memory retirement");
    state = previousState;
    expect(retireRoutingReceipts(receipts, inventory, remove, persist) && receipts.empty(),
        "proved Devour route and rule failed to retire after inventory recovered");
    expect(state.size() == 2U && state[0].tuple == routingObject(foreignRule)->tuple &&
        state[1].tuple == routingObject(foreignRoute)->tuple,
        "a colliding foreign route or rule did not survive exact receipt cleanup");
}

void sameProtocolCollisionRemainsAmbiguous()
{
    auto owned = dnsRule(WireGuardAddressFamily::Ipv4);
    appendAttribute(owned, FRA_PROTOCOL, DevourRoutingProtocol);
    auto foreign = owned;
    appendAttribute(foreign, FRA_UID_RANGE, fib_rule_uid_range{1000U, 1000U});
    const auto exact = *routingObject(owned);
    const auto collision = *routingObject(foreign);
    expect(routingDeleteDecision(exact, {exact, collision}) == RoutingDeleteDecision::Ambiguous,
        "a second same-protocol selector could be deleted by a wildcard");
    expect(routingDeleteDecision(exact, {collision}) == RoutingDeleteDecision::Ambiguous,
        "a changed same-protocol tuple was treated as absent");
    expect(routingDeleteDecision(exact, {exact, exact}) == RoutingDeleteDecision::Ambiguous,
        "an identical duplicate was misattributed");
}

void pendingRoutingRecordsRetireOnlyTheirExactTuple(const WireGuardAddressFamily family)
{
    const auto routeRequest = routeMessage(family, 0U, DevourRoutingProtocol,
        nativeRouteScope(family), 0U, 51820U, 4U);
    auto routeObserved = routeRequest;
    routeObserved[NLMSG_HDRLEN + offsetof(rtmsg, rtm_table)] = RT_TABLE_COMPAT;
    if (family == WireGuardAddressFamily::Ipv6) {
        appendAttribute(routeObserved, RTA_PRIORITY, std::uint32_t{1024U});
        appendAttribute(routeObserved, RTA_PREF, std::uint8_t{0U});
    }
    auto routeForeign = routeObserved;
    routeForeign[NLMSG_HDRLEN + offsetof(rtmsg, rtm_protocol)] = RTPROT_STATIC;
    auto changedRoute = routeObserved;
    appendAttribute(changedRoute, RTA_NH_ID, std::uint32_t{17U});

    auto ruleRequest = dnsRule(family);
    ruleRequest[NLMSG_HDRLEN + offsetof(fib_rule_hdr, table)] = RT_TABLE_UNSPEC;
    appendAttribute(ruleRequest, FRA_PROTOCOL, DevourRoutingProtocol);
    auto ruleObserved = dnsRule(family, std::uint16_t{65535U});
    appendAttribute(ruleObserved, FRA_PROTOCOL, DevourRoutingProtocol);
    const auto ruleForeign = dnsRule(family, std::uint16_t{65535U});
    auto changedRule = dnsRule(family, std::uint16_t{123U});
    appendAttribute(changedRule, FRA_PROTOCOL, DevourRoutingProtocol);

    const auto check = [&](const auto& request, const auto& observed, const auto& foreign, const auto& changed) {
        const RoutingNonce nonce{0U, 1U, 2U, 3U};
        const auto intent = encodeRoutingRecord(request, nonce, RoutingRecordPhase::Intent);
        const auto record = decodeRoutingRecord(intent);
        const auto exact = routingObject(observed);
        const auto similar = routingObject(foreign);
        const auto altered = routingObject(changed);
        expect(record && record->nonce == nonce && record->phase == RoutingRecordPhase::Intent &&
                exact && similar && altered, "failed to reopen a pending intent or to parse its inventory");
        expect(routingDeleteDecision(*record, {*exact, *similar}) == RoutingDeleteDecision::Exact,
            "pending intent failed to match a kernel-normalized creation");
        expect(routingDeleteDecision(*record, {*exact, *altered}) == RoutingDeleteDecision::Ambiguous,
            "an overlapping same-protocol tuple permitted a blind deletion");
        expect(routingDeleteDecision(*record, {*altered}) == RoutingDeleteDecision::Absent,
            "a changed tuple was adopted by a pending intent");
        for (const auto& objects : {std::vector{*exact, *similar}, std::vector<RoutingObject>{}, std::vector{*similar}}) {
            auto state = objects;
            RoutingReceipts stored{intent};
            expect(retireRoutingReceipts(stored, [&](auto) { return std::optional(state); },
                [&](const auto& object) {
                    return object.tuple == exact->tuple &&
                        std::erase_if(state, [&](const auto& live) { return live.tuple == object.tuple; }) == 1U;
                }, [&](auto remaining, const auto&) { stored = std::move(remaining); return true; }) &&
                stored.empty() && (objects.empty() ? state.empty() :
                    state.size() == 1U && state.front().tuple == similar->tuple),
                "route/rule intent recovery lost a foreign object or retained an absent intent");
        }
        auto invalid = intent;
        invalid.pop_back();
        expect(!decodeRoutingRecord(invalid), "a truncated pending record acquired authority");
        const auto finalized = decodeRoutingRecord(encodeRoutingRecord(observed, nonce, RoutingRecordPhase::Finalized));
        expect(finalized && finalized->nonce == nonce && finalized->phase == RoutingRecordPhase::Finalized &&
                routingDeleteDecision(*finalized, {*exact}) == RoutingDeleteDecision::Exact,
            "finalization did not preserve the exact creation and nonce");
    };
    check(routeRequest, routeObserved, routeForeign, changedRoute);
    check(ruleRequest, ruleObserved, ruleForeign, changedRule);
}

void unmarkedLegacyHysteriaIsOnlyNamedDebt()
{
    const auto bytes = dnsRule(WireGuardAddressFamily::Ipv4);
    const auto legacy = routingObject(bytes);
    expect(legacy && useDevourPriority(*legacy) && legacy->protocol != DevourRoutingProtocol &&
        routingDebt(*legacy) == "rule:ipv4:9002:table:254",
        "the legacy shared selector was not recognized as named residual debt");
    bool attempted = false;
    expect(retireRoutingReceipts({},
        [&](auto) { return std::optional(std::vector{*legacy}); },
        [&](auto) { attempted = true; return false; }, [](const auto&, const auto&) { return true; }) && !attempted,
        "a legacy Hysteria selector seeded ownership without a receipt");
}

void missingLedgerUsesOnlyWriteAheadTuples()
{
    constexpr auto family = WireGuardAddressFamily::Ipv4;
    auto request = dnsRule(family);
    request[NLMSG_HDRLEN + offsetof(fib_rule_hdr, table)] = RT_TABLE_UNSPEC;
    appendAttribute(request, FRA_PROTOCOL, DevourRoutingProtocol);
    auto exactRule = dnsRule(family, std::uint16_t{65535U});
    appendAttribute(exactRule, FRA_PROTOCOL, DevourRoutingProtocol);
    auto foreignAction = exactRule;
    foreignAction[NLMSG_HDRLEN + offsetof(fib_rule_hdr, action)] = FR_ACT_UNREACHABLE;
    auto foreignSelector = exactRule;
    appendAttribute(foreignSelector, FRA_UID_RANGE, fib_rule_uid_range{1000U, 1000U});

    const RoutingNonce nonce{1U};
    const auto intent = encodeRoutingRecord(request, nonce, RoutingRecordPhase::Intent);
    const auto echo = encodeRoutingRecord(exactRule, nonce, RoutingRecordPhase::Finalized);
    const auto owned = *routingObject(exactRule);
    const auto changedAction = *routingObject(foreignAction);
    const auto changedSelector = *routingObject(foreignSelector);
    expect(routingRecoveryRecords(std::nullopt, std::nullopt).empty() &&
        routingRecoveryRecords(RoutingReceipts{echo}, RoutingReceipts{}).empty(),
        "unavailable write-ahead data or a stale primary ledger supplied authority");
    const auto fallback = routingRecoveryRecords(std::nullopt, RoutingReceipts{intent});
    expect(fallback == RoutingReceipts{intent}, "fallback lost the nonce-bearing intent");
    expect(routingRecoveryRecords(RoutingReceipts{echo}, RoutingReceipts{intent}) == RoutingReceipts{echo},
        "matching ledgers lost their finalized kernel receipt");

    const auto receipt = *decodeRoutingRecord(fallback.front());
    expect(routingDeleteDecision(receipt, {changedAction, changedSelector}) == RoutingDeleteDecision::Absent,
        "the Hysteria priority/table range authorized a different action or selector");
    expect(routingDeleteDecision(receipt, {owned, changedAction}) == RoutingDeleteDecision::Exact &&
        routingDeleteDecision(receipt, {owned, changedSelector}) == RoutingDeleteDecision::Ambiguous,
        "the fallback failed to distinguish exact ownership from a potentially overlapping delete");
}

RoutingObject legacyRule(const WireGuardAddressFamily family, const std::uint32_t priority,
    const std::uint32_t table, const std::optional<std::uint32_t> mark = {})
{
    fib_rule_hdr rule{};
    rule.family = nativeFamily(family);
    rule.action = FR_ACT_TO_TBL;
    NetlinkMessage message(RTM_NEWRULE, NLM_F_MULTI, 41U, rule);
    if (!message.appendValue(FRA_PRIORITY, priority) || !message.appendValue(FRA_TABLE, table) ||
        (mark && (!message.appendValue(FRA_FWMARK, *mark) || !message.appendValue(FRA_FWMASK, UINT32_MAX))))
        throw std::runtime_error("could not encode the legacy fixture");
    return *routingObject(RoutingMessage(message.bytes().begin(), message.bytes().end()));
}

void legacySelectorsNeverSeedRetirement()
{
    constexpr auto family = WireGuardAddressFamily::Ipv4;
    const LinuxOwnedLink oldLink{"rbwg0", "wireguard", {}, 7U};
    const auto anchor = legacyRule(family, 10000U, RT_TABLE_MAIN, 51820U);
    const auto terminal = legacyRule(family, 10001U, 51820U);
    const LinuxRoutingRetirementPlan plan{.objects = {anchor.original, terminal.original}, .links = {oldLink}};
    std::vector<std::string> debt;
    const auto retired = applyRoutingRetirement(plan,
        [&](auto) { return std::optional(std::vector{anchor, terminal}); },
        [&](const auto&) { throw std::runtime_error("legacy rule selected"); return false; }, debt);
    expect(retired.empty() && debt.empty() && useDevourPriority(anchor) && useDevourTable(terminal.table),
        "legacy selector acquired delete authority or stopped being detected");
    applyRoutingLinkRetirement(plan,
        [](const auto&, bool*) -> bool { throw std::runtime_error("legacy link selected"); }, debt);
    auto markedNeighbour = terminal.original;
    appendAttribute(markedNeighbour, FRA_PROTOCOL, std::uint8_t{RTPROT_STATIC});
    expect(routingDeleteDecision(terminal, {terminal, *routingObject(markedNeighbour)}) == RoutingDeleteDecision::Ambiguous,
        "Jammy treats protocol zero as a wildcard during rule deletion");
}

void ordinaryLinkChecksAddressProvenanceBeforeGeneratedRoutes()
{
    constexpr auto family = WireGuardAddressFamily::Ipv4;
    const WireGuardIpPrefix owned{{family, {10, 88, 0, 1}}, 24U};
    const WireGuardIpPrefix foreign{{family, {192, 0, 2, 10}}, 24U};
    auto bytes = routeMessage(family, 0U, RTPROT_KERNEL, RT_SCOPE_LINK, 0U, RT_TABLE_MAIN, 7U);
    auto* route = reinterpret_cast<rtmsg*>(NLMSG_DATA(reinterpret_cast<nlmsghdr*>(bytes.data())));
    route->rtm_dst_len = 24U;
    const std::array<std::uint8_t, 4> network{192, 0, 2, 0};
    appendAttribute(bytes, RTA_DST, network);
    const auto generated = routingObject(bytes);
    expect(generated && routeGeneratedByAddress(*generated, 7U, {{foreign, 0U}}),
        "fixture is not a kernel route generated by the attached foreign prefix");
    auto forged = bytes;
    appendAttribute(forged, RTA_PRIORITY, std::uint32_t{424242});
    expect(!routeGeneratedByAddress(*routingObject(forged), 7U, {{foreign, 0U}}),
        "a foreign same-prefix route imitating RTPROT_KERNEL was scoped to link deletion");
    expect(!routeGeneratedByAddress(*generated, 7U, {{owned, 0U}}) &&
        !linkAddressesAreOwned(std::vector{owned, foreign}, [&](const auto& prefix) { return prefix == owned; }),
        "ordinary deletion accepted a foreign address or its generated routes");
    expect(linkAddressesAreOwned(std::vector{owned}, [&](const auto& prefix) { return prefix == owned; }),
        "ordinary deletion refused a receipt-backed address");
    const LinuxOwnedLink link{"rbwg0", "wireguard", "devour:link:v1:rbwg0:0123456789abcdef0123456789abcdef", 7U};
    for (const auto version : {family, WireGuardAddressFamily::Ipv6}) {
        const WireGuardIpPrefix prefix{{version, {10, 88, 0, 1}}, 24U};
        const ObservedLinkAddress created{prefix, AddressMetricMarker | 45U};
        const auto saved = addressReceipt(link, created);
        const auto matchesSaved = [&](const auto& candidate) { return addressReceipt(link, candidate) == saved; };
        expect(!saved.empty() && linkAddressesAreOwned(std::vector{created}, matchesSaved),
            "creation metric was not bound to the address receipt");
        expect(!linkAddressesAreOwned(std::vector{ObservedLinkAddress{prefix, 0U}}, matchesSaved) &&
            !linkAddressesAreOwned(std::vector{ObservedLinkAddress{prefix, AddressMetricMarker | 46U}}, matchesSaved),
            "same-prefix address replacement inherited another creation receipt");
    }
    expect(!routeGeneratedByAddress(*generated, 7U, {{foreign, AddressMetricMarker | 45U}}),
        "a same-prefix connected route without the creation metric was treated as generated");
}

void guardReplacementCarriesTheInventoryGeneration()
{
    const LinuxNftGuardSpec spec{.table = "devour_rbwg0", .interfaceName = "rbwg0",
        .marker = "devour-vpn:v1:rbwg0:51820:203.0.113.1:443", .rulePrefix = "devour-vpn:v1:",
        .markComment = "wireguard-mark", .priority = -150,
        .endpoint = {{WireGuardAddressFamily::Ipv4, {203, 0, 113, 1}}, 443}, .udp = true, .mark = 51820U};
    const auto batch = buildNftGuardBatch(spec, {42U}, 99U);
    expect(batch && batch->tableSequence && batch->rejectSequence, "generation-bound replacement did not encode");
    auto remaining = batch->bytes.size();
    auto* message = reinterpret_cast<const nlmsghdr*>(batch->bytes.data());
    expect(message->nlmsg_type == NFNL_MSG_BATCH_BEGIN, "replacement missed batch begin");
    bool carriesGeneration = false;
    expect(forEachAttribute(std::span(batch->bytes).subspan(NLMSG_LENGTH(sizeof(nfgenmsg)),
        message->nlmsg_len - NLMSG_LENGTH(sizeof(nfgenmsg))), [&](auto type, auto payload) {
        std::uint32_t value{};
        carriesGeneration = type == NFNL_BATCH_GENID && readValue(payload, value) && ntohl(value) == 99U;
        return true;
    }) && carriesGeneration, "ordinary replacement omitted the compare generation");
    message = NLMSG_NEXT(message, remaining);
    expect(message->nlmsg_type == ((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_DELTABLE),
        "old guard was not retired inside the replacement batch");
    message = NLMSG_NEXT(message, remaining);
    expect(message->nlmsg_type == ((NFNL_SUBSYS_NFTABLES << 8U) | NFT_MSG_NEWTABLE) &&
        ((message->nlmsg_flags & NLM_F_EXCL) != 0U), "replacement was not an exclusive create in the same batch");
    expect(!buildNftGuardBatch(spec, {42U}, 0U), "replacement accepted an unbound generation");
}

void forcedWireGuardLinkRetirementReportsForeignAndUnverifiedSeparately()
{
    const LinuxOwnedLink link{"rbwg0", "wireguard", "devour:link:v1:rbwg0:0123456789abcdef0123456789abcdef", 7U};
    for (const bool foreignOnly : {true, false}) {
        std::vector<std::string> debt;
        applyRoutingLinkRetirement({.objects = {}, .links = {link}}, [&](const auto& owned, bool* retained) {
            expect(owned == link && owned.owned(), "retirement used another link identity");
            *retained = foreignOnly;
            return false;
        }, debt);
        expect(debt == std::vector<std::string>{foreignOnly ? "preserved:link-dependencies:rbwg0"
                                                          : "link:retirement-unverified:rbwg0"},
            "retirement did not distinguish foreign state from unverified owned cleanup");
    }
}

void nexthopGroupsKeepTheForeignRouteDependency()
{
    const Nexthops entries{
        {10U, {.index = 2U, .group = {}}},
        {11U, {.index = 7U, .group = {}}},
        {20U, {.index = 0U, .group = {10U, 11U}}},
    };
    expect(nexthopIndependent(entries, 20U, 3U),
        "a group bound to the underlay prevented an unrelated tunnel delete");
    expect(!nexthopIndependent(entries, 20U, 7U),
        "a group using the tunnel failed to protect its foreign route");
    expect(!nexthopIndependent(entries, 30U, 7U),
        "an unresolved next hop authorized a tunnel delete");
}

void hysteriaKeepsEndpointAndOptionalLanExclusions()
{
    for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
        LinuxUserspaceTunnelPlan plan{};
        plan.endpoint.address.family = family;
        plan.endpoint.address.bytes[0] = 42U;
        const auto literal = WireGuardIpPrefix{
            plan.endpoint.address, static_cast<std::uint8_t>(familyBytes(family) * 8U)};
        expect(hysteriaExclusions(plan) == std::vector{literal}, "literal endpoint exclusion missing");
        plan.excludeLan = true;
        const auto withLan = hysteriaExclusions(plan);
        expect(withLan.size() == 7U && withLan.back() == literal &&
            std::ranges::count_if(withLan, [](const auto& entry) {
                return entry.address.family == WireGuardAddressFamily::Ipv6;
            }) == (family == WireGuardAddressFamily::Ipv6 ? 3 : 2),
            "LAN routing did not retain the dual-stack exclusions and literal endpoint");
    }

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
            pendingRoutingRecordsRetireOnlyTheirExactTuple(family);
        }
        retirementUsesOnlyExactKernelReceipts();
        sameProtocolCollisionRemainsAmbiguous();
        unmarkedLegacyHysteriaIsOnlyNamedDebt();
        missingLedgerUsesOnlyWriteAheadTuples();
        legacySelectorsNeverSeedRetirement();
        ordinaryLinkChecksAddressProvenanceBeforeGeneratedRoutes();
        guardReplacementCarriesTheInventoryGeneration();
        forcedWireGuardLinkRetirementReportsForeignAndUnverifiedSeparately();
        nexthopGroupsKeepTheForeignRouteDependency();
        hysteriaKeepsEndpointAndOptionalLanExclusions();
    } catch (const std::exception& error) {
        std::cerr << "Linux Hysteria2 policy-rule test failed: " << error.what() << '\n';
        return 1;
    }
    std::cout << "Linux Hysteria2 policy-rule wire tests passed (" << cases << " checks)\n";
    return 0;
}
