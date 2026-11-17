#include "agent/AgentManagedAwgContract.h"

#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <nlohmann/json.hpp>
#include <set>
#include <string>
#include <utility>

namespace devour::agent {
namespace {
using Json = nlohmann::json;
constexpr std::array<std::uint8_t, 7> kMagic{'R','B','A','W','G','J','1'};
constexpr std::uint8_t kVersion = 1U;
constexpr std::size_t kChecksum = 32U;

bool ascii(std::string_view v, std::size_t max = MaximumAgentManagedAwgStringBytes) noexcept
{
    return !v.empty() && v.size() <= max && std::ranges::all_of(v, [](unsigned char c) { return c >= 0x20 && c < 0x7f; });
}

bool hex(std::string_view v, std::size_t bytes) noexcept
{
    return v.size() == bytes * 2U && std::ranges::all_of(v, [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

bool dig(std::string_view v) noexcept { return hex(v, 32U); }

std::string hex32(const std::array<std::uint8_t, 32>& bytes)
{
    constexpr char h[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (auto b : bytes) {
        out.push_back(h[(b >> 4U) & 0xfU]);
        out.push_back(h[b & 0xfU]);
    }
    return out;
}

std::string sha(std::string_view text)
{
    auto d = profile::sha256(text);
    return d ? hex32(*d) : std::string{};
}

std::string hashJson(const Json& j) { return sha(j.dump(-1, ' ', true)); }

bool uuid(std::string_view v) noexcept
{
    if (v.size() != 36U) return false;
    for (std::size_t i = 0; i < v.size(); ++i) {
        const char c = v[i];
        if (i == 8U || i == 13U || i == 18U || i == 23U) {
            if (c != '-') return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

bool nonzero(const std::array<std::uint8_t, 16>& g) noexcept
{
    return std::ranges::any_of(g, [](auto b) { return b != 0U; });
}

bool validAddr(const WireGuardIpAddress& a) noexcept
{
    const std::size_t n = a.family == WireGuardAddressFamily::Ipv4 ? 4U : a.family == WireGuardAddressFamily::Ipv6 ? 16U : 0U;
    if (n == 0U) return false;
    bool any = false;
    for (std::size_t i = 0; i < n; ++i) any = any || a.bytes[i] != 0U;
    for (std::size_t i = n; i < a.bytes.size(); ++i) if (a.bytes[i] != 0U) return false;
    return any;
}

bool hostClear(const WireGuardIpPrefix& p) noexcept
{
    const std::size_t n = p.address.family == WireGuardAddressFamily::Ipv4 ? 4U : 16U;
    const unsigned bits = p.prefixLength;
    for (std::size_t i = 0; i < n; ++i) {
        const unsigned first = static_cast<unsigned>(i * 8U);
        std::uint8_t mask = 0U;
        if (bits >= first + 8U) mask = 0xffU;
        else if (bits > first) mask = static_cast<std::uint8_t>(0xffU << (8U - (bits - first)));
        if ((p.address.bytes[i] & static_cast<std::uint8_t>(~mask)) != 0U) return false;
    }
    return true;
}

bool validPrefix(const WireGuardIpPrefix& p) noexcept
{
    const auto max = p.address.family == WireGuardAddressFamily::Ipv4 ? 32U : p.address.family == WireGuardAddressFamily::Ipv6 ? 128U : 0U;
    if (max == 0U || p.prefixLength > max) return false;
    if (p.prefixLength == 0U) return hostClear(p);
    // Zero is a valid canonical network address (0.0.0.0/5 and ::/1 in
    // the signed LAN complement), even though it is never a host address.
    return (validAddr(p.address) || std::ranges::all_of(p.address.bytes, [](const auto byte) { return byte == 0U; })) && hostClear(p);
}

bool validInterfacePrefix(const WireGuardIpPrefix& p) noexcept
{
    const auto max = p.address.family == WireGuardAddressFamily::Ipv4 ? 32U :
        p.address.family == WireGuardAddressFamily::Ipv6 ? 128U : 0U;
    // An interface stores its host address with the subnet's prefix length.
    // Only routes require their host bits to be zero.
    return max != 0U && p.prefixLength <= max && validAddr(p.address);
}

Json addrJson(const WireGuardIpAddress& a)
{
    constexpr char h[] = "0123456789abcdef";
    const std::size_t n = a.family == WireGuardAddressFamily::Ipv4 ? 4U : 16U;
    std::string bytes;
    bytes.reserve(n * 2U);
    for (std::size_t i = 0; i < n; ++i) {
        bytes.push_back(h[(a.bytes[i] >> 4U) & 0xfU]);
        bytes.push_back(h[a.bytes[i] & 0xfU]);
    }
    return Json{{"family", a.family == WireGuardAddressFamily::Ipv4 ? 4 : 6}, {"bytes", bytes}};
}

Json prefixJson(const WireGuardIpPrefix& p) { return Json{{"address", addrJson(p.address)}, {"prefixLength", p.prefixLength}}; }
std::string addrKey(const WireGuardIpAddress& a) { return addrJson(a).dump(-1, ' ', true); }
std::string prefixKey(const WireGuardIpPrefix& p) { return prefixJson(p).dump(-1, ' ', true); }

bool validPrefixes(const std::vector<WireGuardIpPrefix>& v,
    const std::size_t maximumItems = MaximumAgentManagedAwgNetworkItems) noexcept
{
    if (v.size() > maximumItems) return false;
    std::set<std::string> seen;
    for (const auto& p : v) if (!validPrefix(p) || !seen.insert(prefixKey(p)).second) return false;
    return true;
}

bool validInterfacePrefixes(const std::vector<WireGuardIpPrefix>& v) noexcept
{
    if (v.size() > MaximumAgentManagedAwgNetworkItems) return false;
    std::set<std::string> seen;
    for (const auto& p : v) if (!validInterfacePrefix(p) || !seen.insert(prefixKey(p)).second) return false;
    return true;
}

bool validDns(const std::vector<WireGuardIpAddress>& v) noexcept
{
    if (v.size() > MaximumAgentManagedAwgNetworkItems) return false;
    std::set<std::string> seen;
    for (const auto& a : v) if (!validAddr(a) || !seen.insert(addrKey(a)).second) return false;
    return true;
}

bool routesWithinPeerAuthority(const std::vector<WireGuardIpPrefix>& routes,
    const std::vector<WireGuardIpPrefix>& allowed) noexcept
{
    return !routes.empty() && validPrefixes(routes, MaximumAgentManagedAwgPayloadRoutes) &&
        validPrefixes(allowed) && std::ranges::all_of(routes, [&](const auto& route) {
        return std::ranges::any_of(allowed, [&](const auto& authority) {
            if (route.address.family != authority.address.family || route.prefixLength < authority.prefixLength) return false;
            for (unsigned bit = 0U; bit < authority.prefixLength; ++bit) {
                const auto mask = static_cast<std::uint8_t>(1U << (7U - bit % 8U));
                if ((route.address.bytes[bit / 8U] & mask) != (authority.address.bytes[bit / 8U] & mask)) return false;
            }
            return true;
        });
    });
}

bool validEndpoint(const AgentManagedAwgEndpoint& e) noexcept
{
    return e.protocol == "udp" && e.endpoint.port != 0U && isValidWireGuardEndpointAddress(e.endpoint.address) && dig(e.resolutionDigest);
}

Json prefixArray(const std::vector<WireGuardIpPrefix>& v)
{
    Json a = Json::array();
    for (const auto& p : v) a.push_back(prefixJson(p));
    return a;
}

Json dnsArray(const std::vector<WireGuardIpAddress>& v)
{
    Json a = Json::array();
    for (const auto& d : v) a.push_back(addrJson(d));
    return a;
}

Json endpointJson(const AgentManagedAwgEndpoint& e)
{
    return Json{{"address", addrJson(e.endpoint.address)}, {"port", e.endpoint.port}, {"protocol", e.protocol}, {"resolutionDigest", e.resolutionDigest}};
}

Json requestJson(const AgentManagedAwgStartRequest& r)
{
    Json result{{"operationId", r.operationId}, {"machineSessionId", r.machineSessionId}, {"sessionId", r.sessionId},
                {"generation", r.generation}, {"leaseId", r.leaseId}, {"principalDigest", r.principalDigest},
                {"logonDigest", r.logonDigest}, {"authorizationEpoch", r.authorizationEpoch}, {"candidateId", r.candidateId},
                {"candidateDigest", r.candidateDigest}, {"profileDigest", r.profileDigest}, {"candidateEndpoint", endpointJson(r.candidateEndpoint)},
                {"expectedAdapterGuidNativeHex", agentManagedAwgNativeGuidHex(r.expectedAdapterGuidNative)},
                {"expectedInterfaceAddresses", prefixArray(r.expectedInterfaceAddresses)}, {"expectedAllowedRoutes", prefixArray(r.expectedAllowedRoutes)},
                {"expectedDnsServers", dnsArray(r.expectedDnsServers)}, {"expectedMtu", r.expectedMtu},
                {"quickConfigurationSha256", r.quickConfigurationSha256}, {"sealedConfigRecordDigest", r.sealedConfigRecordDigest},
                {"helperServiceName", r.helperServiceName}, {"helperSha256", r.helperSha256}, {"helperAppIdDigest", r.helperAppIdDigest},
                {"createdMonotonicMs", r.createdMonotonicMs}, {"createdUnixSeconds", r.createdUnixSeconds}};
    if (r.agentOwnsPayload) result["agentOwnsPayload"] = true;
    return result;
}

Json specJson(const AgentManagedAwgEndpointPermitSpec& s)
{
    return Json{{"operationId", s.operationId}, {"generation", s.generation}, {"candidateDigest", s.candidateDigest},
                {"helperAppIdDigest", s.helperAppIdDigest}, {"endpoint", endpointJson(s.endpoint)}, {"dynamicOnly", s.dynamicOnly}};
}

Json permitJson(const AgentManagedAwgPermitReceipt& r)
{
    return Json{{"receiptId", r.receiptId}, {"receiptDigest", r.receiptDigest}, {"spec", specJson(r.spec)}, {"observed", r.observed}};
}

Json networkJson(const AgentManagedAwgObservedNetwork& n)
{
    return Json{{"adapterGuidNativeHex", n.adapterGuidNativeHex}, {"interfaceLuid", n.interfaceLuid}, {"ifIndex", n.ifIndex},
                {"mtu", n.mtu}, {"metric", n.metric}, {"interfaceAddresses", prefixArray(n.interfaceAddresses)},
                {"ownedRoutes", prefixArray(n.ownedRoutes)}, {"dnsServers", dnsArray(n.dnsServers)},
                {"networkStateDocument", n.networkStateDocument}, {"networkStateSha256", n.networkStateSha256}};
}

Json observationJson(AgentManagedAwgNativeObservation o, bool includeDigest)
{
    if (!includeDigest) o.observationDigest.clear();
    Json result{{"contractId", o.contractId}, {"capability", o.capability}, {"abiVersion", o.abiVersion}, {"operationId", o.operationId},
                {"sessionId", o.sessionId}, {"generation", o.generation}, {"candidateDigest", o.candidateDigest},
                {"helperPid", o.helperPid}, {"helperProcessCreationTime", o.helperProcessCreationTime}, {"helperServiceName", o.helperServiceName},
                {"helperSha256", o.helperSha256}, {"network", networkJson(o.network)}, {"engineHealthy", o.engineHealthy},
                {"nativeAuthenticated", o.nativeAuthenticated}, {"rxObserved", o.rxObserved}, {"rxBytes", o.rxBytes}, {"txBytes", o.txBytes},
                {"counterIdentity", o.counterIdentity}, {"errorCode", o.errorCode}, {"observedUnixSeconds", o.observedUnixSeconds},
                {"observationDigest", o.observationDigest}};
    if (!o.payloadActive) result["payloadActive"] = false;
    return result;
}

Json receiptJson(const AgentManagedAwgNetworkReceipt& r)
{
    Json t = Json::array(); for (const auto& x : r.tunnelPermitReceipts) t.push_back(permitJson(x));
    Json d = Json::array(); for (const auto& x : r.dnsPermitReceipts) d.push_back(permitJson(x));
    return Json{{"operationId", r.operationId}, {"generation", r.generation}, {"candidateDigest", r.candidateDigest},
                {"globalBlockGeneration", r.globalBlockGeneration}, {"endpointPermitReceipt", permitJson(r.endpointPermitReceipt)},
                {"tunnelPermitReceipts", t}, {"dnsPermitReceipts", d}, {"observedNetworkStateSha256", r.observedNetworkStateSha256},
                {"cleanupReceiptDigest", r.cleanupReceiptDigest}, {"publishedUnixSeconds", r.publishedUnixSeconds}};
}

Json journalJson(AgentManagedAwgJournalRecord r, bool includeDigest)
{
    if (!includeDigest) r.recordDigest.clear();
    Json j{{"phase", static_cast<std::uint8_t>(r.phase)}, {"request", requestJson(r.request)},
           {"terminalReason", static_cast<std::uint8_t>(r.terminalReason)}, {"revision", r.revision}, {"recordDigest", r.recordDigest}};
    j["observation"] = r.observation ? observationJson(*r.observation, true) : Json(nullptr);
    j["networkReceipt"] = r.networkReceipt ? receiptJson(*r.networkReceipt) : Json(nullptr);
    return j;
}


void u32(std::vector<std::uint8_t>& out, std::uint32_t v)
{
    for (std::size_t i = 0; i < 4U; ++i) out.push_back(static_cast<std::uint8_t>((v >> (i * 8U)) & 0xffU));
}

bool readU32(std::span<const std::uint8_t> b, std::size_t& off, std::uint32_t& v) noexcept
{
    if (off > b.size() || b.size() - off < 4U) return false;
    v = 0U;
    for (std::size_t i = 0; i < 4U; ++i) v |= static_cast<std::uint32_t>(b[off + i]) << (i * 8U);
    off += 4U;
    return true;
}

bool validPhase(AgentManagedAwgJournalPhase p) noexcept
{
    return p >= AgentManagedAwgJournalPhase::Prepared && p <= AgentManagedAwgJournalPhase::ProtectedTerminal;
}

bool validVpnError(VpnAdapterError error) noexcept
{
    return error >= VpnAdapterError::None && error <= VpnAdapterError::RetirementDebt;
}

bool legal(AgentManagedAwgJournalPhase cur, AgentManagedAwgJournalPhase next) noexcept
{
    if (!validPhase(cur) || !validPhase(next) || cur == AgentManagedAwgJournalPhase::Completed) return false;
    if (next == AgentManagedAwgJournalPhase::StopRequested) return true;
    if (cur == AgentManagedAwgJournalPhase::ProtectedTerminal) return false;
    if (next == AgentManagedAwgJournalPhase::ProtectedTerminal) return true;
    return static_cast<std::uint8_t>(next) == static_cast<std::uint8_t>(cur) + 1U;
}

std::optional<std::uint8_t> byteFrom(std::string_view s) noexcept
{
    unsigned int v = 0;
    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v, 16);
    if (ec != std::errc{} || ptr != s.data() + s.size() || v > 255U) return std::nullopt;
    return static_cast<std::uint8_t>(v);
}

std::optional<std::array<std::uint8_t, 16>> guidFrom(std::string_view s) noexcept
{
    if (!hex(s, 16U)) return std::nullopt;
    std::array<std::uint8_t, 16> out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        auto b = byteFrom(std::string_view(s.data() + i * 2U, 2U));
        if (!b) return std::nullopt;
        out[i] = *b;
    }
    return out;
}

std::optional<WireGuardIpAddress> addrFrom(const Json& j) noexcept
{
    try {
        if (!j.is_object() || j.size() != 2U || !j.at("family").is_number_integer() || !j.at("bytes").is_string()) return std::nullopt;
        const int fam = j.at("family").get<int>();
        const std::size_t n = fam == 4 ? 4U : fam == 6 ? 16U : 0U;
        const auto text = j.at("bytes").get<std::string>();
        if (n == 0U || !hex(text, n)) return std::nullopt;
        WireGuardIpAddress a{.family = fam == 4 ? WireGuardAddressFamily::Ipv4 : WireGuardAddressFamily::Ipv6};
        for (std::size_t i = 0; i < n; ++i) {
            auto b = byteFrom(std::string_view(text.data() + i * 2U, 2U));
            if (!b) return std::nullopt;
            a.bytes[i] = *b;
        }
        return a;
    } catch (...) { return std::nullopt; }
}

std::optional<WireGuardIpPrefix> prefixFrom(const Json& j, const bool interfaceAddress = false) noexcept
{
    try {
        if (!j.is_object() || j.size() != 2U) return std::nullopt;
        auto a = addrFrom(j.at("address"));
        if (!a || !j.at("prefixLength").is_number_unsigned()) return std::nullopt;
        auto bits = j.at("prefixLength").get<std::uint64_t>();
        if (bits > 255U) return std::nullopt;
        WireGuardIpPrefix p{.address = *a, .prefixLength = static_cast<std::uint8_t>(bits)};
        return (interfaceAddress ? validInterfacePrefix(p) : validPrefix(p))
            ? std::optional<WireGuardIpPrefix>{p} : std::nullopt;
    } catch (...) { return std::nullopt; }
}

std::optional<std::vector<WireGuardIpPrefix>> prefixesFrom(const Json& j, const bool interfaceAddresses = false,
    const std::size_t maximumItems = MaximumAgentManagedAwgNetworkItems) noexcept
{
    if (!j.is_array() || j.size() > maximumItems) return std::nullopt;
    std::vector<WireGuardIpPrefix> out;
    for (const auto& item : j) {
        auto p = prefixFrom(item, interfaceAddresses);
        if (!p) return std::nullopt;
        out.push_back(*p);
    }
    return (interfaceAddresses ? validInterfacePrefixes(out) : validPrefixes(out, maximumItems))
        ? std::optional<std::vector<WireGuardIpPrefix>>{std::move(out)} : std::nullopt;
}

std::optional<std::vector<WireGuardIpAddress>> dnsFrom(const Json& j) noexcept
{
    if (!j.is_array() || j.size() > MaximumAgentManagedAwgNetworkItems) return std::nullopt;
    std::vector<WireGuardIpAddress> out;
    for (const auto& item : j) {
        auto a = addrFrom(item);
        if (!a) return std::nullopt;
        out.push_back(*a);
    }
    return validDns(out) ? std::optional<std::vector<WireGuardIpAddress>>{std::move(out)} : std::nullopt;
}

std::optional<AgentManagedAwgEndpoint> endpointFrom(const Json& j) noexcept
{
    try {
        if (!j.is_object() || j.size() != 4U) return std::nullopt;
        auto a = addrFrom(j.at("address"));
        auto port = j.at("port").get<std::uint64_t>();
        if (!a || port == 0U || port > (std::numeric_limits<std::uint16_t>::max)()) return std::nullopt;
        AgentManagedAwgEndpoint e{.endpoint = WireGuardEndpoint{.address = *a, .port = static_cast<std::uint16_t>(port)},
                                  .protocol = j.at("protocol").get<std::string>(),
                                  .resolutionDigest = j.at("resolutionDigest").get<std::string>()};
        return validEndpoint(e) ? std::optional<AgentManagedAwgEndpoint>{e} : std::nullopt;
    } catch (...) { return std::nullopt; }
}

std::optional<AgentManagedAwgStartRequest> requestFrom(const Json& j) noexcept
{
    try {
        if (!j.is_object() || (j.size() != 24U && !(j.size() == 25U && j.contains("agentOwnsPayload")))) return std::nullopt;
        auto ep = endpointFrom(j.at("candidateEndpoint"));
        auto guid = guidFrom(j.at("expectedAdapterGuidNativeHex").get<std::string>());
        auto addrs = prefixesFrom(j.at("expectedInterfaceAddresses"), /*interfaceAddresses=*/true);
        auto routes = prefixesFrom(j.at("expectedAllowedRoutes"));
        auto dns = dnsFrom(j.at("expectedDnsServers"));
        if (!ep || !guid || !addrs || !routes || !dns) return std::nullopt;
        AgentManagedAwgStartRequest r;
        r.operationId = j.at("operationId").get<std::string>();
        r.machineSessionId = j.at("machineSessionId").get<std::string>();
        r.sessionId = j.at("sessionId").get<std::string>();
        r.generation = j.at("generation").get<std::uint64_t>();
        r.leaseId = j.at("leaseId").get<std::string>();
        r.principalDigest = j.at("principalDigest").get<std::string>();
        r.logonDigest = j.at("logonDigest").get<std::string>();
        r.authorizationEpoch = j.at("authorizationEpoch").get<std::uint64_t>();
        r.candidateId = j.at("candidateId").get<std::string>();
        r.candidateDigest = j.at("candidateDigest").get<std::string>();
        r.profileDigest = j.at("profileDigest").get<std::string>();
        r.candidateEndpoint = *ep;
        r.expectedAdapterGuidNative = *guid;
        r.expectedInterfaceAddresses = *addrs;
        r.expectedAllowedRoutes = *routes;
        r.expectedDnsServers = *dns;
        r.expectedMtu = j.at("expectedMtu").get<std::uint16_t>();
        r.quickConfigurationSha256 = j.at("quickConfigurationSha256").get<std::string>();
        r.sealedConfigRecordDigest = j.at("sealedConfigRecordDigest").get<std::string>();
        r.helperServiceName = j.at("helperServiceName").get<std::string>();
        r.helperSha256 = j.at("helperSha256").get<std::string>();
        r.helperAppIdDigest = j.at("helperAppIdDigest").get<std::string>();
        r.createdMonotonicMs = j.at("createdMonotonicMs").get<std::uint64_t>();
        r.createdUnixSeconds = j.at("createdUnixSeconds").get<std::uint64_t>();
        r.agentOwnsPayload = j.value("agentOwnsPayload", false);
        return validateAgentManagedAwgStartRequest(r) == AgentManagedAwgValidationError::None ? std::optional<AgentManagedAwgStartRequest>{r} : std::nullopt;
    } catch (...) { return std::nullopt; }
}


std::optional<AgentManagedAwgEndpointPermitSpec> specFrom(const Json& j) noexcept
{
    try {
        if (!j.is_object() || j.size() != 6U) return std::nullopt;
        auto ep = endpointFrom(j.at("endpoint"));
        if (!ep) return std::nullopt;
        AgentManagedAwgEndpointPermitSpec s;
        s.operationId = j.at("operationId").get<std::string>();
        s.generation = j.at("generation").get<std::uint64_t>();
        s.candidateDigest = j.at("candidateDigest").get<std::string>();
        s.helperAppIdDigest = j.at("helperAppIdDigest").get<std::string>();
        s.endpoint = *ep;
        s.dynamicOnly = j.at("dynamicOnly").get<bool>();
        return s;
    } catch (...) { return std::nullopt; }
}

std::optional<AgentManagedAwgPermitReceipt> permitFrom(const Json& j) noexcept
{
    try {
        if (!j.is_object() || j.size() != 4U) return std::nullopt;
        auto spec = specFrom(j.at("spec"));
        if (!spec) return std::nullopt;
        AgentManagedAwgPermitReceipt r;
        r.receiptId = j.at("receiptId").get<std::string>();
        r.receiptDigest = j.at("receiptDigest").get<std::string>();
        r.spec = *spec;
        r.observed = j.at("observed").get<bool>();
        return r;
    } catch (...) { return std::nullopt; }
}

std::optional<AgentManagedAwgObservedNetwork> networkFrom(const Json& j) noexcept
{
    try {
        if (!j.is_object() || j.size() != 10U) return std::nullopt;
        auto addrs = prefixesFrom(j.at("interfaceAddresses"), /*interfaceAddresses=*/true);
        auto routes = prefixesFrom(j.at("ownedRoutes"), false, MaximumAgentManagedAwgPayloadRoutes);
        auto dns = dnsFrom(j.at("dnsServers"));
        if (!addrs || !routes || !dns) return std::nullopt;
        AgentManagedAwgObservedNetwork n;
        n.adapterGuidNativeHex = j.at("adapterGuidNativeHex").get<std::string>();
        n.interfaceLuid = j.at("interfaceLuid").get<std::uint64_t>();
        n.ifIndex = j.at("ifIndex").get<std::uint32_t>();
        n.mtu = j.at("mtu").get<std::uint32_t>();
        n.metric = j.at("metric").get<std::uint32_t>();
        n.interfaceAddresses = *addrs;
        n.ownedRoutes = *routes;
        n.dnsServers = *dns;
        n.networkStateDocument = j.at("networkStateDocument").get<std::string>();
        n.networkStateSha256 = j.at("networkStateSha256").get<std::string>();
        return n;
    } catch (...) { return std::nullopt; }
}

std::optional<AgentManagedAwgNativeObservation> observationFrom(const Json& j) noexcept
{
    try {
        if (!j.is_object() || (j.size() != 21U && !(j.size() == 22U && j.contains("payloadActive")))) return std::nullopt;
        auto net = networkFrom(j.at("network"));
        if (!net) return std::nullopt;
        AgentManagedAwgNativeObservation o;
        o.contractId = j.at("contractId").get<std::string>();
        o.capability = j.at("capability").get<std::string>();
        o.abiVersion = j.at("abiVersion").get<std::uint32_t>();
        o.operationId = j.at("operationId").get<std::string>();
        o.sessionId = j.at("sessionId").get<std::string>();
        o.generation = j.at("generation").get<std::uint64_t>();
        o.candidateDigest = j.at("candidateDigest").get<std::string>();
        o.helperPid = j.at("helperPid").get<std::uint32_t>();
        o.helperProcessCreationTime = j.at("helperProcessCreationTime").get<std::uint64_t>();
        o.helperServiceName = j.at("helperServiceName").get<std::string>();
        o.helperSha256 = j.at("helperSha256").get<std::string>();
        o.network = *net;
        o.engineHealthy = j.at("engineHealthy").get<bool>();
        o.nativeAuthenticated = j.at("nativeAuthenticated").get<bool>();
        o.rxObserved = j.at("rxObserved").get<bool>();
        o.rxBytes = j.at("rxBytes").get<std::uint64_t>();
        o.txBytes = j.at("txBytes").get<std::uint64_t>();
        o.counterIdentity = j.at("counterIdentity").get<std::string>();
        o.errorCode = j.at("errorCode").get<std::string>();
        o.observedUnixSeconds = j.at("observedUnixSeconds").get<std::uint64_t>();
        o.observationDigest = j.at("observationDigest").get<std::string>();
        o.payloadActive = j.value("payloadActive", true);
        return o;
    } catch (...) { return std::nullopt; }
}

std::optional<AgentManagedAwgNetworkReceipt> receiptFrom(const Json& j) noexcept
{
    try {
        if (!j.is_object() || j.size() != 10U || !j.at("tunnelPermitReceipts").is_array() || !j.at("dnsPermitReceipts").is_array()) return std::nullopt;
        auto ep = permitFrom(j.at("endpointPermitReceipt"));
        if (!ep) return std::nullopt;
        AgentManagedAwgNetworkReceipt r;
        r.operationId = j.at("operationId").get<std::string>();
        r.generation = j.at("generation").get<std::uint64_t>();
        r.candidateDigest = j.at("candidateDigest").get<std::string>();
        r.globalBlockGeneration = j.at("globalBlockGeneration").get<std::uint64_t>();
        r.endpointPermitReceipt = *ep;
        for (const auto& x : j.at("tunnelPermitReceipts")) { auto p = permitFrom(x); if (!p) return std::nullopt; r.tunnelPermitReceipts.push_back(*p); }
        for (const auto& x : j.at("dnsPermitReceipts")) { auto p = permitFrom(x); if (!p) return std::nullopt; r.dnsPermitReceipts.push_back(*p); }
        r.observedNetworkStateSha256 = j.at("observedNetworkStateSha256").get<std::string>();
        r.cleanupReceiptDigest = j.at("cleanupReceiptDigest").get<std::string>();
        r.publishedUnixSeconds = j.at("publishedUnixSeconds").get<std::uint64_t>();
        return r;
    } catch (...) { return std::nullopt; }
}

bool receiptBasic(const AgentManagedAwgPermitReceipt& r) noexcept
{
    return ascii(r.receiptId) && dig(r.receiptDigest) && r.observed;
}

bool sameSpec(const AgentManagedAwgEndpointPermitSpec& s, const AgentManagedAwgStartRequest& r) noexcept
{
    return s.operationId == r.operationId && s.generation == r.generation && s.candidateDigest == r.candidateDigest &&
        s.helperAppIdDigest == r.helperAppIdDigest && s.endpoint == r.candidateEndpoint && s.dynamicOnly;
}

bool validNetworkStateDocument(const std::string_view text) noexcept
{
    // Retain the previously accepted single-line representation for durable
    // older records. The native observer emits this specific LF-delimited
    // canonical format; LF is framing, not permission for other controls.
    if (ascii(text, MaximumAgentManagedAwgNetworkStateDocumentBytes)) return true;
    constexpr std::string_view header = "devour.managed-awg.network.v1\n";
    if (text.size() > MaximumAgentManagedAwgNetworkStateDocumentBytes ||
        !text.starts_with(header) || text.size() == header.size() || !text.ends_with('\n') ||
        !std::ranges::all_of(text, [](const unsigned char c) {
            return c == '\n' || (c >= 0x20U && c < 0x7fU);
        })) return false;
    constexpr std::array<std::string_view, 8U> keys{
        "address:", "dns:", "guid:", "index:", "ipv6-family:", "luid:", "mtu:", "route:"};
    std::string_view previous;
    std::size_t count = 0U;
    for (std::size_t offset = header.size(); offset < text.size();) {
        const auto end = text.find('\n', offset);
        if (end == std::string_view::npos || end == offset || ++count > MaximumAgentManagedAwgNetworkFacts) return false;
        const auto line = text.substr(offset, end - offset);
        if ((!previous.empty() && line <= previous) ||
            std::ranges::none_of(keys, [line](const auto key) { return line.starts_with(key); })) return false;
        previous = line;
        offset = end + 1U;
    }
    return true;
}

bool validNetwork(const AgentManagedAwgObservedNetwork& n) noexcept
{
    return hex(n.adapterGuidNativeHex, 16U) && n.interfaceLuid != 0U && n.ifIndex != 0U && n.mtu != 0U &&
        validInterfacePrefixes(n.interfaceAddresses) && validPrefixes(n.ownedRoutes, MaximumAgentManagedAwgPayloadRoutes) && validDns(n.dnsServers) &&
        validNetworkStateDocument(n.networkStateDocument) && dig(n.networkStateSha256) &&
        n.networkStateSha256 == sha(n.networkStateDocument);
}

AgentManagedAwgLifecycleResult fail(
    AgentManagedAwgJournalRecord r,
    AgentManagedAwgValidationError e,
    AgentManagedAwgJournalPhase at,
    VpnAdapterError reason) noexcept
{
    r.phase = AgentManagedAwgJournalPhase::ProtectedTerminal;
    r.terminalReason = reason;
    ++r.revision;
    r.recordDigest = digestAgentManagedAwgJournalRecord(r);
    return {.record = std::move(r), .error = e, .failedAt = at};
}

AgentManagedAwgValidationError step(AgentManagedAwgJournalRecord& r, AgentManagedAwgJournalPhase p) noexcept
{
    const auto e = advanceAgentManagedAwgJournalRecord(r, p);
    if (e == AgentManagedAwgValidationError::None) r.recordDigest = digestAgentManagedAwgJournalRecord(r);
    return e;
}

} // namespace


bool AgentManagedAwgCodecResult::encoded() const noexcept { return error == AgentManagedAwgValidationError::None && !bytes.empty(); }
bool AgentManagedAwgJournalLoad::loaded() const noexcept { return error == AgentManagedAwgValidationError::None && record.has_value(); }
bool AgentManagedAwgLifecycleResult::succeeded() const noexcept { return error == AgentManagedAwgValidationError::None; }

std::string_view agentManagedAwgValidationErrorCode(AgentManagedAwgValidationError e) noexcept
{
    switch (e) {
    case AgentManagedAwgValidationError::None: return "none";
    case AgentManagedAwgValidationError::MissingField: return "missing_field";
    case AgentManagedAwgValidationError::OversizedField: return "oversized_field";
    case AgentManagedAwgValidationError::InvalidContract: return "invalid_contract";
    case AgentManagedAwgValidationError::LegacyContract: return "legacy_contract";
    case AgentManagedAwgValidationError::InvalidCapability: return "invalid_capability";
    case AgentManagedAwgValidationError::InvalidAbi: return "invalid_abi";
    case AgentManagedAwgValidationError::InvalidMode: return "invalid_mode";
    case AgentManagedAwgValidationError::InvalidDigest: return "invalid_digest";
    case AgentManagedAwgValidationError::InvalidIdentifier: return "invalid_identifier";
    case AgentManagedAwgValidationError::InvalidGeneration: return "invalid_generation";
    case AgentManagedAwgValidationError::InvalidEndpoint: return "invalid_endpoint";
    case AgentManagedAwgValidationError::InvalidHelperIdentity: return "invalid_helper_identity";
    case AgentManagedAwgValidationError::InvalidNetworkObservation: return "invalid_network_observation";
    case AgentManagedAwgValidationError::InvalidPermit: return "invalid_permit";
    case AgentManagedAwgValidationError::InvalidPhase: return "invalid_phase";
    case AgentManagedAwgValidationError::ImmutableMismatch: return "immutable_mismatch";
    case AgentManagedAwgValidationError::NotReady: return "not_ready";
    case AgentManagedAwgValidationError::CodecInvalid: return "codec_invalid";
    case AgentManagedAwgValidationError::OversizedRecord: return "oversized_record";
    case AgentManagedAwgValidationError::DuplicateValue: return "duplicate_value";
    }
    return "unknown";
}

std::string_view agentManagedAwgJournalPhaseCode(AgentManagedAwgJournalPhase p) noexcept
{
    switch (p) {
    case AgentManagedAwgJournalPhase::Empty: return "empty";
    case AgentManagedAwgJournalPhase::Prepared: return "prepared";
    case AgentManagedAwgJournalPhase::GlobalBlockArmed: return "global_block_armed";
    case AgentManagedAwgJournalPhase::EndpointPermitArmed: return "endpoint_permit_armed";
    case AgentManagedAwgJournalPhase::HelperStartRequested: return "helper_start_requested";
    case AgentManagedAwgJournalPhase::HelperStarted: return "helper_started";
    case AgentManagedAwgJournalPhase::NativeObservationAccepted: return "native_observation_accepted";
    case AgentManagedAwgJournalPhase::TunnelPermitsCommitted: return "tunnel_permits_committed";
    case AgentManagedAwgJournalPhase::PublishedOnline: return "published_online";
    case AgentManagedAwgJournalPhase::StopRequested: return "stop_requested";
    case AgentManagedAwgJournalPhase::HelperStopped: return "helper_stopped";
    case AgentManagedAwgJournalPhase::NetworkCleanupProved: return "network_cleanup_proved";
    case AgentManagedAwgJournalPhase::PermitsRemoved: return "permits_removed";
    case AgentManagedAwgJournalPhase::Completed: return "completed";
    case AgentManagedAwgJournalPhase::ProtectedTerminal: return "protected_terminal";
    }
    return "unknown";
}

AgentManagedAwgValidationError validateAgentManagedAwgEngineManifest(
    const AgentManagedAwgEngineManifest& m,
    std::string_view expectedDllSha256,
    std::string_view expectedWintunSha256) noexcept
{
    if (m.contractId == "RAWG0004") return AgentManagedAwgValidationError::LegacyContract;
    if (m.contractId != AgentManagedAwgContractId) return AgentManagedAwgValidationError::InvalidContract;
    if (m.capability != AgentManagedAwgCapability) return AgentManagedAwgValidationError::InvalidCapability;
    if (m.abiVersion != AgentManagedAwgAbiVersion || m.abiStructSize != AgentManagedAwgAbiStructSize ||
        m.firewallMode != AgentManagedAwgFirewallMode || m.capabilityWord != AgentManagedAwgExpectedCapabilityWord) return AgentManagedAwgValidationError::InvalidAbi;
    if (m.mode != AgentManagedAwgMode || m.legacyExport != AgentManagedAwgLegacyExport ||
        m.managedExport != AgentManagedAwgManagedExport || !m.helperFirewallDisabledByAbi) return AgentManagedAwgValidationError::InvalidMode;
    if (!dig(m.dllSha256) || !dig(m.wintunSha256) || !dig(m.sourceTreeDigest) || !dig(m.patchDigest) || !dig(m.manifestDigest)) return AgentManagedAwgValidationError::InvalidDigest;
    if (m.dllSha256 != expectedDllSha256 || m.wintunSha256 != expectedWintunSha256) return AgentManagedAwgValidationError::ImmutableMismatch;
    return AgentManagedAwgValidationError::None;
}

AgentManagedAwgValidationError validateAgentManagedAwgStartRequest(const AgentManagedAwgStartRequest& r) noexcept
{
    if (!uuid(r.operationId) || !uuid(r.machineSessionId) || !uuid(r.sessionId) || !uuid(r.leaseId) || !ascii(r.candidateId)) return AgentManagedAwgValidationError::InvalidIdentifier;
    if (r.generation == 0U || r.authorizationEpoch == 0U || r.createdMonotonicMs == 0U || r.createdUnixSeconds == 0U) return AgentManagedAwgValidationError::InvalidGeneration;
    if (!dig(r.principalDigest) || !dig(r.logonDigest) || !dig(r.candidateDigest) || !dig(r.profileDigest) || !dig(r.quickConfigurationSha256) ||
        !dig(r.sealedConfigRecordDigest) || !dig(r.helperSha256) || !dig(r.helperAppIdDigest)) return AgentManagedAwgValidationError::InvalidDigest;
    if (!validEndpoint(r.candidateEndpoint)) return AgentManagedAwgValidationError::InvalidEndpoint;
    if (!nonzero(r.expectedAdapterGuidNative) || !validInterfacePrefixes(r.expectedInterfaceAddresses) || !validPrefixes(r.expectedAllowedRoutes) ||
        !validDns(r.expectedDnsServers) || r.expectedInterfaceAddresses.empty() || r.expectedAllowedRoutes.empty() ||
        (!r.agentOwnsPayload && r.expectedDnsServers.empty()) || r.expectedMtu == 0U) return AgentManagedAwgValidationError::InvalidNetworkObservation;
    if (r.helperServiceName != AgentManagedAwgFixedHelperServiceName &&
        !(r.agentOwnsPayload && r.helperServiceName == AgentManagedAwgReserveHelperServiceName)) return AgentManagedAwgValidationError::InvalidHelperIdentity;
    return AgentManagedAwgValidationError::None;
}

AgentManagedAwgValidationError validateAgentManagedAwgEndpointPermitSpec(const AgentManagedAwgEndpointPermitSpec& s, const AgentManagedAwgStartRequest& r) noexcept
{
    if (!uuid(s.operationId) || s.generation == 0U || !dig(s.candidateDigest) || !dig(s.helperAppIdDigest) || !validEndpoint(s.endpoint) || !s.dynamicOnly) return AgentManagedAwgValidationError::InvalidPermit;
    return sameSpec(s, r) ? AgentManagedAwgValidationError::None : AgentManagedAwgValidationError::ImmutableMismatch;
}

AgentManagedAwgValidationError validateAgentManagedAwgNativeObservation(const AgentManagedAwgNativeObservation& o, const AgentManagedAwgStartRequest& r) noexcept
{
    if (o.contractId != AgentManagedAwgContractId) return AgentManagedAwgValidationError::InvalidContract;
    if (o.capability != AgentManagedAwgCapability) return AgentManagedAwgValidationError::InvalidCapability;
    if (o.abiVersion != AgentManagedAwgObservationVersion) return AgentManagedAwgValidationError::InvalidAbi;
    if (o.operationId != r.operationId || o.sessionId != r.sessionId || o.generation != r.generation || o.candidateDigest != r.candidateDigest ||
        o.helperSha256 != r.helperSha256 || o.helperServiceName != r.helperServiceName) return AgentManagedAwgValidationError::ImmutableMismatch;
    if (o.helperPid == 0U || o.helperProcessCreationTime == 0U ||
        (o.helperServiceName != AgentManagedAwgFixedHelperServiceName &&
         !(r.agentOwnsPayload && o.helperServiceName == AgentManagedAwgReserveHelperServiceName))) return AgentManagedAwgValidationError::InvalidHelperIdentity;
    const bool neutral = r.agentOwnsPayload && !o.payloadActive;
    // The service commits the OS payload independently of the peer's
    // AllowedIPs. Inverse routing narrows that authority and publishes no
    // adapter-wide DNS; the authenticated observation records the actual plan.
    const bool payloadMatches = o.network.interfaceAddresses == r.expectedInterfaceAddresses &&
        (r.agentOwnsPayload
            ? routesWithinPeerAuthority(o.network.ownedRoutes, r.expectedAllowedRoutes) &&
                std::ranges::all_of(o.network.dnsServers, [&](const auto& server) {
                    return std::ranges::find(r.expectedDnsServers, server) != r.expectedDnsServers.end();
                })
            : o.network.ownedRoutes == r.expectedAllowedRoutes && o.network.dnsServers == r.expectedDnsServers);
    if (!o.engineHealthy || o.observedUnixSeconds == 0U || !ascii(o.counterIdentity) || !validNetwork(o.network) ||
        o.network.adapterGuidNativeHex != agentManagedAwgNativeGuidHex(r.expectedAdapterGuidNative) ||
        (!o.payloadActive && !r.agentOwnsPayload) ||
        (neutral ? (!o.network.interfaceAddresses.empty() || !o.network.ownedRoutes.empty() || !o.network.dnsServers.empty()) :
          !payloadMatches) || o.network.mtu != r.expectedMtu) return AgentManagedAwgValidationError::InvalidNetworkObservation;
    if (!o.errorCode.empty() && !ascii(o.errorCode)) return AgentManagedAwgValidationError::InvalidNetworkObservation;
    if (!dig(o.observationDigest) || o.observationDigest != digestAgentManagedAwgNativeObservation(o)) return AgentManagedAwgValidationError::InvalidDigest;
    return AgentManagedAwgValidationError::None;
}


AgentManagedAwgValidationError validateAgentManagedAwgNetworkReceipt(
    const AgentManagedAwgNetworkReceipt& r,
    const AgentManagedAwgStartRequest& request,
    const AgentManagedAwgNativeObservation& o) noexcept
{
    if (r.operationId != request.operationId || r.generation != request.generation || r.candidateDigest != request.candidateDigest || r.globalBlockGeneration == 0U) return AgentManagedAwgValidationError::ImmutableMismatch;
    if (r.observedNetworkStateSha256 != o.network.networkStateSha256 || !dig(r.observedNetworkStateSha256) ||
        (!r.cleanupReceiptDigest.empty() && !dig(r.cleanupReceiptDigest)) || r.publishedUnixSeconds == 0U) return AgentManagedAwgValidationError::InvalidPermit;
    if (!receiptBasic(r.endpointPermitReceipt) || validateAgentManagedAwgEndpointPermitSpec(r.endpointPermitReceipt.spec, request) != AgentManagedAwgValidationError::None) return AgentManagedAwgValidationError::InvalidPermit;
    const bool neutral = request.agentOwnsPayload && !o.payloadActive;
    if ((neutral ? (!r.tunnelPermitReceipts.empty() || !r.dnsPermitReceipts.empty()) :
            (r.tunnelPermitReceipts.empty() || (r.dnsPermitReceipts.empty() && !o.network.dnsServers.empty()))) ||
        r.tunnelPermitReceipts.size() > MaximumAgentManagedAwgNetworkItems || r.dnsPermitReceipts.size() > MaximumAgentManagedAwgNetworkItems) return AgentManagedAwgValidationError::InvalidPermit;
    std::set<std::string> ids;
    ids.insert(r.endpointPermitReceipt.receiptId);
    for (const auto& p : r.tunnelPermitReceipts) {
        if (!receiptBasic(p) || validateAgentManagedAwgEndpointPermitSpec(p.spec, request) != AgentManagedAwgValidationError::None || !ids.insert(p.receiptId).second) return AgentManagedAwgValidationError::InvalidPermit;
    }
    for (const auto& p : r.dnsPermitReceipts) {
        if (!receiptBasic(p) || validateAgentManagedAwgEndpointPermitSpec(p.spec, request) != AgentManagedAwgValidationError::None || !ids.insert(p.receiptId).second) return AgentManagedAwgValidationError::InvalidPermit;
    }
    return AgentManagedAwgValidationError::None;
}

AgentManagedAwgValidationError validateAgentManagedAwgJournalRecord(const AgentManagedAwgJournalRecord& r) noexcept
{
    if (!validPhase(r.phase) || !validVpnError(r.terminalReason)) return AgentManagedAwgValidationError::InvalidPhase;
    auto e = validateAgentManagedAwgStartRequest(r.request);
    if (e != AgentManagedAwgValidationError::None) return e;
    if (r.revision == 0U) return AgentManagedAwgValidationError::InvalidGeneration;
    const auto pv = static_cast<std::uint8_t>(r.phase);
    if (r.observation) {
        e = validateAgentManagedAwgNativeObservation(*r.observation, r.request);
        if (e != AgentManagedAwgValidationError::None) return e;
    }
    if (r.networkReceipt) {
        if (!r.observation) return AgentManagedAwgValidationError::MissingField;
        e = validateAgentManagedAwgNetworkReceipt(*r.networkReceipt, r.request, *r.observation);
        if (e != AgentManagedAwgValidationError::None) return e;
        if (pv >= static_cast<std::uint8_t>(AgentManagedAwgJournalPhase::PermitsRemoved) && !dig(r.networkReceipt->cleanupReceiptDigest)) {
            return AgentManagedAwgValidationError::InvalidPermit;
        }
    }
    if (pv >= 6U && pv <= 8U && !r.observation) return AgentManagedAwgValidationError::MissingField;
    if (pv >= 7U && pv <= 8U && !r.networkReceipt) return AgentManagedAwgValidationError::MissingField;
    // In agent-owned payload mode phase 8 is a durable publication milestone.
    // Later suspend/resume checkpoints can truthfully record a degraded peer;
    // Online readiness is still derived from the current observation below.
    if (r.phase == AgentManagedAwgJournalPhase::PublishedOnline &&
        (!r.observation || (!r.request.agentOwnsPayload && (!r.observation->nativeAuthenticated || !r.observation->rxObserved))))
        return AgentManagedAwgValidationError::NotReady;
    if (r.phase == AgentManagedAwgJournalPhase::ProtectedTerminal && r.terminalReason == VpnAdapterError::None) return AgentManagedAwgValidationError::InvalidPhase;
    if (r.phase != AgentManagedAwgJournalPhase::ProtectedTerminal && r.terminalReason != VpnAdapterError::None) return AgentManagedAwgValidationError::InvalidPhase;
    if (!dig(r.recordDigest) || r.recordDigest != digestAgentManagedAwgJournalRecord(r)) return AgentManagedAwgValidationError::InvalidDigest;
    return AgentManagedAwgValidationError::None;
}

AgentManagedAwgDigest digestAgentManagedAwgStartRequest(const AgentManagedAwgStartRequest& r) { return hashJson(requestJson(r)); }
AgentManagedAwgDigest digestAgentManagedAwgNativeObservation(const AgentManagedAwgNativeObservation& o) { return hashJson(observationJson(o, false)); }
AgentManagedAwgDigest digestAgentManagedAwgObservedNetwork(const AgentManagedAwgObservedNetwork& n) { return hashJson(networkJson(n)); }
AgentManagedAwgDigest digestAgentManagedAwgJournalRecord(const AgentManagedAwgJournalRecord& r) { return hashJson(journalJson(r, false)); }

std::string agentManagedAwgNativeGuidHex(const std::array<std::uint8_t, 16>& g)
{
    constexpr char h[] = "0123456789abcdef";
    std::string out;
    out.reserve(32);
    for (auto b : g) { out.push_back(h[(b >> 4U) & 0xfU]); out.push_back(h[b & 0xfU]); }
    return out;
}

AgentManagedAwgCodecResult encodeAgentManagedAwgJournal(const AgentManagedAwgJournalRecord& r)
{
    auto e = validateAgentManagedAwgJournalRecord(r);
    if (e != AgentManagedAwgValidationError::None) return {.error = e};
    const auto payload = journalJson(r, true).dump(-1, ' ', true);
    if (payload.size() > MaximumAgentManagedAwgJournalBytes) return {.error = AgentManagedAwgValidationError::OversizedRecord};
    std::vector<std::uint8_t> b;
    b.insert(b.end(), kMagic.begin(), kMagic.end());
    b.push_back(kVersion);
    u32(b, static_cast<std::uint32_t>(payload.size()));
    b.insert(b.end(), payload.begin(), payload.end());
    auto sum = profile::sha256(std::string_view(reinterpret_cast<const char*>(b.data()), b.size()));
    if (!sum) return {.error = AgentManagedAwgValidationError::CodecInvalid};
    b.insert(b.end(), sum->begin(), sum->end());
    if (b.size() > MaximumAgentManagedAwgJournalBytes) return {.error = AgentManagedAwgValidationError::OversizedRecord};
    return {.bytes = std::move(b), .error = AgentManagedAwgValidationError::None};
}

AgentManagedAwgJournalLoad decodeAgentManagedAwgJournal(std::span<const std::uint8_t> b) noexcept
{
    try {
        if (b.size() < kMagic.size() + 1U + 4U + kChecksum || b.size() > MaximumAgentManagedAwgJournalBytes) return {.error = AgentManagedAwgValidationError::CodecInvalid};
        std::size_t off = 0;
        if (!std::equal(kMagic.begin(), kMagic.end(), b.begin())) return {.error = AgentManagedAwgValidationError::CodecInvalid};
        off += kMagic.size();
        if (b[off++] != kVersion) return {.error = AgentManagedAwgValidationError::CodecInvalid};
        std::uint32_t len = 0;
        if (!readU32(b, off, len) || b.size() != off + len + kChecksum) return {.error = AgentManagedAwgValidationError::CodecInvalid};
        auto sum = profile::sha256(std::string_view(reinterpret_cast<const char*>(b.data()), off + len));
        if (!sum || !std::equal(sum->begin(), sum->end(), b.begin() + static_cast<std::ptrdiff_t>(off + len))) return {.error = AgentManagedAwgValidationError::CodecInvalid};
        const std::string text(reinterpret_cast<const char*>(b.data() + off), len);
        const auto j = Json::parse(text, nullptr, true, true);
        if (!j.is_object() || j.size() != 7U) return {.error = AgentManagedAwgValidationError::CodecInvalid};
        auto req = requestFrom(j.at("request"));
        if (!req) return {.error = AgentManagedAwgValidationError::CodecInvalid};
        auto rawPhase = j.at("phase").get<std::uint64_t>();
        if (rawPhase > 255U) return {.error = AgentManagedAwgValidationError::InvalidPhase};
        AgentManagedAwgJournalRecord r;
        r.phase = static_cast<AgentManagedAwgJournalPhase>(rawPhase);
        r.request = *req;
        r.terminalReason = static_cast<VpnAdapterError>(j.at("terminalReason").get<std::uint8_t>());
        r.revision = j.at("revision").get<std::uint64_t>();
        r.recordDigest = j.at("recordDigest").get<std::string>();
        if (!j.at("observation").is_null()) { auto o = observationFrom(j.at("observation")); if (!o) return {.error = AgentManagedAwgValidationError::CodecInvalid}; r.observation = *o; }
        if (!j.at("networkReceipt").is_null()) { auto nr = receiptFrom(j.at("networkReceipt")); if (!nr) return {.error = AgentManagedAwgValidationError::CodecInvalid}; r.networkReceipt = *nr; }
        const auto validation = validateAgentManagedAwgJournalRecord(r);
        if (validation != AgentManagedAwgValidationError::None) return {.error = validation};
        return {.record = std::move(r), .error = AgentManagedAwgValidationError::None};
    } catch (...) { return {.error = AgentManagedAwgValidationError::CodecInvalid}; }
}


AgentManagedAwgValidationError advanceAgentManagedAwgJournalRecord(AgentManagedAwgJournalRecord& r, AgentManagedAwgJournalPhase next) noexcept
{
    if (!legal(r.phase, next)) return AgentManagedAwgValidationError::InvalidPhase;
    r.phase = next;
    ++r.revision;
    if (next != AgentManagedAwgJournalPhase::ProtectedTerminal) r.terminalReason = VpnAdapterError::None;
    return AgentManagedAwgValidationError::None;
}

bool agentManagedAwgReleaseBlocked(const AgentManagedAwgJournalRecord& r) noexcept
{
    return r.phase != AgentManagedAwgJournalPhase::Empty && r.phase != AgentManagedAwgJournalPhase::Completed;
}

bool agentManagedAwgOnlineReady(const AgentManagedAwgJournalRecord& r) noexcept
{
    return r.phase == AgentManagedAwgJournalPhase::PublishedOnline && r.observation && r.networkReceipt &&
        r.observation->payloadActive &&
        r.observation->engineHealthy && r.observation->nativeAuthenticated && r.observation->rxObserved &&
        validateAgentManagedAwgJournalRecord(r) == AgentManagedAwgValidationError::None;
}

AgentManagedAwgLifecycleResult runAgentManagedAwgStartLifecycle(const AgentManagedAwgStartRequest& request, const AgentManagedAwgLifecycleCallbacks& cb) noexcept
{
    try {
        auto e = validateAgentManagedAwgStartRequest(request);
        if (e != AgentManagedAwgValidationError::None) return {.record = AgentManagedAwgJournalRecord{.request = request}, .error = e};
        AgentManagedAwgJournalRecord r{.phase = AgentManagedAwgJournalPhase::Prepared, .request = request, .revision = 1U};
        r.recordDigest = digestAgentManagedAwgJournalRecord(r);
        if (!cb.armGlobalBlock || !cb.armGlobalBlock(request)) return fail(r, AgentManagedAwgValidationError::InvalidPermit, AgentManagedAwgJournalPhase::GlobalBlockArmed, VpnAdapterError::NetworkGuardFailure);
        step(r, AgentManagedAwgJournalPhase::GlobalBlockArmed);

        AgentManagedAwgEndpointPermitSpec eps{.operationId = request.operationId, .generation = request.generation, .candidateDigest = request.candidateDigest,
                                              .helperAppIdDigest = request.helperAppIdDigest, .endpoint = request.candidateEndpoint, .dynamicOnly = true};
        if (!cb.installEndpointPermit) return fail(r, AgentManagedAwgValidationError::InvalidPermit, AgentManagedAwgJournalPhase::EndpointPermitArmed, VpnAdapterError::NetworkGuardFailure);
        auto ep = cb.installEndpointPermit(eps);
        if (!ep || !receiptBasic(*ep) || validateAgentManagedAwgEndpointPermitSpec(ep->spec, request) != AgentManagedAwgValidationError::None) return fail(r, AgentManagedAwgValidationError::InvalidPermit, AgentManagedAwgJournalPhase::EndpointPermitArmed, VpnAdapterError::NetworkGuardFailure);
        if (!cb.observeEndpointPermit || !cb.observeEndpointPermit(eps, *ep)) return fail(r, AgentManagedAwgValidationError::InvalidPermit, AgentManagedAwgJournalPhase::EndpointPermitArmed, VpnAdapterError::NetworkGuardFailure);
        step(r, AgentManagedAwgJournalPhase::EndpointPermitArmed);

        if (!cb.startHelper) return fail(r, AgentManagedAwgValidationError::InvalidHelperIdentity, AgentManagedAwgJournalPhase::HelperStartRequested, VpnAdapterError::BackendUnavailable);
        step(r, AgentManagedAwgJournalPhase::HelperStartRequested);
        if (!cb.startHelper(request)) return fail(r, AgentManagedAwgValidationError::InvalidHelperIdentity, AgentManagedAwgJournalPhase::HelperStarted, VpnAdapterError::BackendUnavailable);
        step(r, AgentManagedAwgJournalPhase::HelperStarted);

        if (!cb.observeNative) return fail(r, AgentManagedAwgValidationError::InvalidNetworkObservation, AgentManagedAwgJournalPhase::NativeObservationAccepted, VpnAdapterError::ObservationFailure);
        auto obs = cb.observeNative(request);
        if (!obs) return fail(r, AgentManagedAwgValidationError::InvalidNetworkObservation, AgentManagedAwgJournalPhase::NativeObservationAccepted, VpnAdapterError::ObservationFailure);
        e = validateAgentManagedAwgNativeObservation(*obs, request);
        if (e != AgentManagedAwgValidationError::None) return fail(r, e, AgentManagedAwgJournalPhase::NativeObservationAccepted, VpnAdapterError::ObservationFailure);
        r.observation = *obs;
        step(r, AgentManagedAwgJournalPhase::NativeObservationAccepted);

        if (!cb.installTunnelPermits) return fail(r, AgentManagedAwgValidationError::InvalidPermit, AgentManagedAwgJournalPhase::TunnelPermitsCommitted, VpnAdapterError::NetworkCommitFailure);
        auto receipt = cb.installTunnelPermits(*obs);
        if (!receipt) return fail(r, AgentManagedAwgValidationError::InvalidPermit, AgentManagedAwgJournalPhase::TunnelPermitsCommitted, VpnAdapterError::NetworkCommitFailure);
        e = validateAgentManagedAwgNetworkReceipt(*receipt, request, *obs);
        if (e != AgentManagedAwgValidationError::None) return fail(r, e, AgentManagedAwgJournalPhase::TunnelPermitsCommitted, VpnAdapterError::NetworkCommitFailure);
        r.networkReceipt = *receipt;
        step(r, AgentManagedAwgJournalPhase::TunnelPermitsCommitted);

        if (!obs->nativeAuthenticated || !obs->rxObserved) return fail(r, AgentManagedAwgValidationError::NotReady, AgentManagedAwgJournalPhase::PublishedOnline, VpnAdapterError::AdapterStateFailure);
        if (!cb.publishOnline || !cb.publishOnline(r)) return fail(r, AgentManagedAwgValidationError::NotReady, AgentManagedAwgJournalPhase::PublishedOnline, VpnAdapterError::AdapterStateFailure);
        step(r, AgentManagedAwgJournalPhase::PublishedOnline);
        return {.record = std::move(r), .error = AgentManagedAwgValidationError::None};
    } catch (...) {
        return {.record = AgentManagedAwgJournalRecord{.request = request}, .error = AgentManagedAwgValidationError::CodecInvalid};
    }
}

AgentManagedAwgLifecycleResult runAgentManagedAwgStopLifecycle(const AgentManagedAwgJournalRecord& current, const AgentManagedAwgLifecycleCallbacks& cb) noexcept
{
    try {
        if (current.phase == AgentManagedAwgJournalPhase::Empty || current.phase == AgentManagedAwgJournalPhase::Completed) return {.record = current, .error = AgentManagedAwgValidationError::InvalidPhase};
        AgentManagedAwgJournalRecord r = current;
        auto e = validateAgentManagedAwgJournalRecord(r);
        if (e != AgentManagedAwgValidationError::None) return {.record = std::move(r), .error = e};
        step(r, AgentManagedAwgJournalPhase::StopRequested);
        if (!cb.stopHelper || !cb.stopHelper(r)) return fail(r, AgentManagedAwgValidationError::InvalidPhase, AgentManagedAwgJournalPhase::HelperStopped, VpnAdapterError::CleanupFailure);
        step(r, AgentManagedAwgJournalPhase::HelperStopped);
        if (!cb.proveNetworkCleanup || !cb.proveNetworkCleanup(r)) return fail(r, AgentManagedAwgValidationError::InvalidNetworkObservation, AgentManagedAwgJournalPhase::NetworkCleanupProved, VpnAdapterError::CleanupFailure);
        step(r, AgentManagedAwgJournalPhase::NetworkCleanupProved);
        if (!cb.removePermits || !cb.removePermits(r)) return fail(r, AgentManagedAwgValidationError::InvalidPermit, AgentManagedAwgJournalPhase::PermitsRemoved, VpnAdapterError::CleanupFailure);
        step(r, AgentManagedAwgJournalPhase::PermitsRemoved);
        step(r, AgentManagedAwgJournalPhase::Completed);
        return {.record = std::move(r), .error = AgentManagedAwgValidationError::None};
    } catch (...) {
        return {.record = current, .error = AgentManagedAwgValidationError::CodecInvalid};
    }
}

} // namespace devour::agent
