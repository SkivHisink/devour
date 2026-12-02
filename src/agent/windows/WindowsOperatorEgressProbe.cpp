#include "agent/windows/WindowsOperatorEgressProbe.h"

#ifdef _WIN32

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <string_view>
#include <utility>

namespace devour::agent {
namespace {
using Clock = std::chrono::steady_clock;
using Io = WindowsDiagnosticIoStatus;
using Tls = WindowsDiagnosticTlsStatus;
constexpr std::size_t BufferLimit = 32768U;
constexpr std::size_t HeaderLimit = 8192U;
constexpr auto MaximumBudget = std::chrono::seconds(5);

struct Origin {
    std::string host;
    std::string authority;
    std::string connectAuthority;
    std::uint16_t port{443U};
    bool numeric{false};
};

bool numericAddress(const std::string& text, bool* ipv6 = nullptr) noexcept {
    IN_ADDR v4{};
    IN6_ADDR v6{};
    if (InetPtonA(AF_INET,text.c_str(),&v4) == 1) { if (ipv6) *ipv6 = false; return true; }
    if (InetPtonA(AF_INET6,text.c_str(),&v6) == 1) { if (ipv6) *ipv6 = true; return true; }
    return false;
}

std::optional<Origin> originFor(const OperatorEgressProbe& endpoint) {
    if (!isValidOperatorEgressProbe(endpoint) || !endpoint.origin.starts_with("https://")) return {};
    Origin result;
    auto authority = std::string_view(endpoint.origin).substr(8U);
    result.authority = authority;
    std::string_view port;
    if (authority.starts_with('[')) {
        const auto bracket = authority.find(']');
        if (bracket == std::string_view::npos) return {};
        result.host = authority.substr(1U,bracket - 1U);
        if (bracket + 1U < authority.size()) {
            if (authority[bracket + 1U] != ':') return {};
            port = authority.substr(bracket + 2U);
        }
    } else {
        const auto colon = authority.find(':');
        result.host = authority.substr(0U,colon);
        if (colon != std::string_view::npos) port = authority.substr(colon + 1U);
    }
    if (!port.empty()) {
        unsigned value = 0;
        const auto parsed = std::from_chars(port.data(),port.data()+port.size(),value);
        if (parsed.ec != std::errc{} || parsed.ptr != port.data()+port.size() || value == 0U || value > 65535U) return {};
        result.port = static_cast<std::uint16_t>(value);
    } else if (authority.ends_with(':')) return {};
    result.numeric = numericAddress(result.host);
    result.connectAuthority = (result.host.find(':') != std::string::npos ? "[" + result.host + "]" : result.host) +
        ':' + std::to_string(result.port);
    return result;
}

std::optional<std::array<std::uint8_t,32>> decodePin(const std::string& text) {
    if (text.empty()) return {};
    if (text.size() != 64U) return {};
    const auto nibble = [](const char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::array<std::uint8_t,32> result{};
    for (std::size_t i = 0; i < result.size(); ++i) {
        const int high = nibble(text[i*2U]), low = nibble(text[i*2U+1U]);
        if (high < 0 || low < 0) return {};
        result[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return result;
}

std::string addressText(const sockaddr* address) {
    if (!address) return {};
    std::array<char,INET6_ADDRSTRLEN> text{};
    if (address->sa_family == AF_INET) {
        const auto& ip = reinterpret_cast<const sockaddr_in*>(address)->sin_addr;
        if (!InetNtopA(AF_INET,const_cast<IN_ADDR*>(&ip),text.data(),text.size())) return {};
    } else if (address->sa_family == AF_INET6) {
        const auto& ip = reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr;
        if (!InetNtopA(AF_INET6,const_cast<IN6_ADDR*>(&ip),text.data(),text.size())) return {};
    } else return {};
    return text.data();
}

bool usableLocal(const sockaddr* address) noexcept {
    if (!address) return false;
    if (address->sa_family == AF_INET) {
        const auto* bytes = reinterpret_cast<const unsigned char*>(&reinterpret_cast<const sockaddr_in*>(address)->sin_addr);
        return bytes[0] != 0U && bytes[0] != 127U && bytes[0] < 224U && !(bytes[0] == 169U && bytes[1] == 254U);
    }
    if (address->sa_family != AF_INET6) return false;
    const auto* ip = &reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr;
    return !IN6_IS_ADDR_UNSPECIFIED(ip) && !IN6_IS_ADDR_LOOPBACK(ip) && !IN6_IS_ADDR_LINKLOCAL(ip) &&
        !IN6_IS_ADDR_MULTICAST(ip) && !IN6_IS_ADDR_V4MAPPED(ip);
}

class SystemApi final : public IWindowsOperatorEgressProbeNativeApi {
public:
    SystemApi() : sockets_(makeWindowsDiagnosticSystemNativePlatform()) {}
    Clock::time_point monotonicNow() const noexcept override { return Clock::now(); }
    std::optional<WindowsDiagnosticBoundNetwork> boundNetwork(const std::uint64_t luid,
        const std::span<const WireGuardIpAddress> suppliedDns) noexcept override {
        try {
            if (!luid || suppliedDns.size() > 4U) return {};
            ULONG bytes = 16384U;
            std::vector<std::uint8_t> storage(bytes);
            auto* adapters = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(storage.data());
            ULONG error = GetAdaptersAddresses(AF_UNSPEC,GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST,
                nullptr,adapters,&bytes);
            if (error == ERROR_BUFFER_OVERFLOW && bytes <= 1024U*1024U) {
                storage.resize(bytes); adapters = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(storage.data());
                error = GetAdaptersAddresses(AF_UNSPEC,GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST,nullptr,adapters,&bytes);
            }
            if (error != NO_ERROR) return {};
            for (auto* adapter = adapters; adapter; adapter = adapter->Next) {
                if (adapter->Luid.Value != luid || adapter->OperStatus != IfOperStatusUp) continue;
                NET_IFINDEX index = 0;
                if (ConvertInterfaceLuidToIndex(&adapter->Luid,&index) != NO_ERROR || !index) return {};
                WindowsDiagnosticBoundNetwork result{.interfaceLuid = luid,.interfaceIndex = index,
                    .bindingEpoch = 1U,.observedAt = Clock::now()};
                for (auto* address = adapter->FirstUnicastAddress; address; address = address->Next) {
                    if (address->DadState != IpDadStatePreferred || !usableLocal(address->Address.lpSockaddr)) continue;
                    const auto text = addressText(address->Address.lpSockaddr);
                    if (text.empty() || result.preferredLocalAddresses.size() >= 8U) continue;
                    result.preferredLocalAddresses.push_back(text);
                    const auto maxPrefix = address->Address.lpSockaddr->sa_family == AF_INET6 ? 128U : 32U;
                    if (address->OnLinkPrefixLength <= maxPrefix)
                        result.tunnelPrefixes.push_back(text + "/" + std::to_string(address->OnLinkPrefixLength));
                }
                if (!suppliedDns.empty()) {
                    for (const auto& server : suppliedDns) {
                        std::array<char,INET6_ADDRSTRLEN> text{};
                        const auto family = server.family == WireGuardAddressFamily::Ipv6 ? AF_INET6 : AF_INET;
                        if (!InetNtopA(family,const_cast<std::uint8_t*>(server.bytes.data()),text.data(),text.size())) return {};
                        result.approvedTunnelDns.emplace_back(text.data());
                    }
                } else {
                    for (auto* server = adapter->FirstDnsServerAddress; server; server = server->Next) {
                        if (!usableLocal(server->Address.lpSockaddr)) continue;
                        const auto text = addressText(server->Address.lpSockaddr);
                        if (!text.empty() && result.approvedTunnelDns.size() < 4U) result.approvedTunnelDns.push_back(text);
                    }
                }
                if (result.preferredLocalAddresses.empty()) return {};
                return result;
            }
            return {};
        } catch (...) { return {}; }
    }
    std::vector<std::string> resolveBound(const WindowsDiagnosticBoundNetwork& network,
        const std::string& host, const WindowsDiagnosticBudget& budget) noexcept override {
        try {
            WindowsDiagnosticNativeOperations operations(sockets_,std::make_shared<WindowsDiagnosticSystemSteadyClock>());
            const WindowsDiagnosticBudget dnsBudget{budget.jobDeadline,
                (std::min)(budget.stageDeadline,Clock::now()+std::chrono::seconds(3)),budget.stop};
            return operations.resolve(network,{.asciiHost=host,.originFormPath="/v1/egress-probe",.policyEpoch=1U},dnsBudget).addresses;
        } catch (...) { return {}; }
    }
    std::unique_ptr<IWindowsDiagnosticSocket> openSocket(const bool ipv6) noexcept override {
        return sockets_->openSocket(ipv6,false);
    }
    bool routeMatches(const WindowsDiagnosticBoundNetwork& network, const std::string& source,
        const std::string& target) noexcept override {
        return sockets_->routeMatches(network.interfaceLuid,network.interfaceIndex,source,target);
    }
    std::unique_ptr<IWindowsDiagnosticTlsContext> openTls(const std::string& host,
        const std::optional<std::array<std::uint8_t,32>>& leaf) noexcept override {
        return makeWindowsOperatorEgressProbeSystemTls(host,leaf);
    }
private:
    std::shared_ptr<IWindowsDiagnosticNativePlatform> sockets_;
};

bool proxyOwned(const WindowsOperatorEgressProbeRequest& request,
    const WindowsUserspaceProcessIdentity& identity) noexcept {
    return request.process && request.proxy && identity.processToken && identity.processId && identity.creationTime100ns &&
        request.process->identity() == identity && request.process->aliveInOwnedJob() &&
        request.process->ownsExactIpv4LoopbackListener(request.proxy->port);
}

class Call {
public:
    Call(IWindowsOperatorEgressProbeNativeApi& api, const Clock::time_point deadline, const std::stop_token stop)
        : api(api), deadline(deadline), budget{deadline,deadline,stop} {}
    bool active() const noexcept { return !budget.stop.stop_requested() && api.monotonicNow() < deadline; }
    bool send(IWindowsDiagnosticSocket& socket, std::span<const std::uint8_t> bytes) {
        for (unsigned attempt = 0U; !bytes.empty() && attempt < 256U && active(); ++attempt) {
            const auto result = socket.send(bytes);
            if (!active() || result.bytes > bytes.size()) return false;
            if (result.status == Io::WouldBlock) {
                if (socket.wait(true,budget) != Io::Complete) return false;
            } else if (result.status == Io::Complete && result.bytes) bytes = bytes.subspan(result.bytes);
            else return false;
        }
        return bytes.empty() && active();
    }
    std::size_t receive(IWindowsDiagnosticSocket& socket, const std::span<std::uint8_t> bytes) {
        for (unsigned attempt = 0U; attempt < 128U && active(); ++attempt) {
            const auto result = socket.receive(bytes);
            if (!active() || result.bytes > bytes.size()) return 0U;
            if (result.status == Io::WouldBlock) {
                if (socket.wait(false,budget) != Io::Complete) return 0U;
            } else return result.status == Io::Complete ? result.bytes : 0U;
        }
        return 0U;
    }
    bool connect(IWindowsDiagnosticSocket& socket, const std::string& target, const std::uint16_t port) {
        if (!active()) return false;
        const auto status = socket.connectNumeric(target,port);
        if (!active() || (status != Io::Complete && status != Io::WouldBlock)) return false;
        if (status == Io::WouldBlock && (socket.wait(true,budget) != Io::Complete || !socket.connectionComplete())) return false;
        return active() && socket.peerIs(target,port);
    }
    IWindowsOperatorEgressProbeNativeApi& api;
    Clock::time_point deadline;
    WindowsDiagnosticBudget budget;
};

std::string base64(const std::span<const std::uint8_t> value) {
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    for (std::size_t offset = 0; offset < value.size(); offset += 3U) {
        const auto left = value.size() - offset;
        const auto bits = (static_cast<unsigned>(value[offset]) << 16U) |
            (left > 1U ? static_cast<unsigned>(value[offset+1U]) << 8U : 0U) |
            (left > 2U ? value[offset+2U] : 0U);
        result.push_back(alphabet[(bits >> 18U) & 63U]); result.push_back(alphabet[(bits >> 12U) & 63U]);
        result.push_back(left > 1U ? alphabet[(bits >> 6U) & 63U] : '=');
        result.push_back(left > 2U ? alphabet[bits & 63U] : '=');
    }
    return result;
}

bool connectProxy(Call& call, IWindowsDiagnosticSocket& socket,
    const WindowsOperatorEgressProbeRequest& request, const Origin& origin) {
    const auto identity = request.process->identity();
    if (!proxyOwned(request,identity) || !socket.bindSource("127.0.0.1") ||
        !socket.localAddressIs("127.0.0.1") || !call.connect(socket,"127.0.0.1",request.proxy->port)) return false;
    auto credentials = request.proxy->username + ':';
    credentials.append(reinterpret_cast<const char*>(request.proxy->password.bytes().data()),request.proxy->password.bytes().size());
    auto encoded = base64({reinterpret_cast<const std::uint8_t*>(credentials.data()),credentials.size()});
    auto connect = "CONNECT " + origin.connectAuthority + " HTTP/1.1\r\nHost: " + origin.connectAuthority +
        "\r\nProxy-Authorization: Basic " + encoded + "\r\nProxy-Connection: keep-alive\r\n\r\n";
    const bool sent = call.send(socket,{reinterpret_cast<const std::uint8_t*>(connect.data()),connect.size()});
    profile::secureWipe({reinterpret_cast<std::uint8_t*>(credentials.data()),credentials.size()});
    profile::secureWipe({reinterpret_cast<std::uint8_t*>(encoded.data()),encoded.size()});
    profile::secureWipe({reinterpret_cast<std::uint8_t*>(connect.data()),connect.size()});
    if (!sent) return false;
    std::string headers;
    // Read only through the CONNECT boundary; no TLS bytes may be discarded.
    for (std::size_t count = 0U; count < HeaderLimit && call.active(); ++count) {
        std::array<std::uint8_t,1> byte{};
        if (call.receive(socket,byte) != 1U) return false;
        headers.push_back(static_cast<char>(byte[0]));
        if (headers.ends_with("\r\n\r\n")) {
            const auto line = headers.find("\r\n");
            return line != std::string::npos && line >= 12U &&
                (headers.starts_with("HTTP/1.1 200") || headers.starts_with("HTTP/1.0 200")) &&
                (line == 12U || headers[12] == ' ') && call.active() && proxyOwned(request,identity) &&
                socket.peerIs("127.0.0.1",request.proxy->port) && socket.localAddressIs("127.0.0.1");
        }
    }
    return false;
}

std::string actualCountry(const std::string_view headers) {
    if (headers.size() > HeaderLimit) return {};
    const auto first = headers.find("\r\n");
    if (first == std::string_view::npos || first < 12U || first > 512U ||
        (!headers.starts_with("HTTP/1.1 204") && !headers.starts_with("HTTP/1.0 204")) ||
        (first > 12U && headers[12] != ' ')) return {};
    std::string region;
    unsigned fields = 0U, regions = 0U, lengths = 0U;
    for (std::size_t offset = first + 2U; offset < headers.size();) {
        const auto end = headers.find("\r\n",offset);
        if (end == std::string_view::npos) return {};
        if (end == offset) return end + 2U == headers.size() && regions == 1U ? region : std::string{};
        const auto line = headers.substr(offset,end-offset);
        const auto colon = line.find(':');
        if (++fields > 64U || line.size() > 512U || colon == std::string_view::npos || !colon || colon > 64U) return {};
        std::string name(line.substr(0U,colon));
        for (auto& c : name) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c-'A'+'a');
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return {};
        }
        auto value = line.substr(colon+1U);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1U);
        while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1U);
        for (const unsigned char c : value) if (c < 32U || c > 126U) return {};
        if (name == "transfer-encoding") return {};
        if (name == "content-length" && (++lengths > 1U || value != "0")) return {};
        if (name == "x-devour-exit-region") {
            if (++regions > 1U || value.size() != 2U || value[0] < 'a' || value[0] > 'z' || value[1] < 'a' || value[1] > 'z') return {};
            region = value;
        }
        offset = end+2U;
    }
    return {};
}

std::string requestCountry(Call& call, IWindowsDiagnosticSocket& socket, const Origin& origin,
    const std::optional<std::array<std::uint8_t,32>>& leafPin,
    const std::optional<std::array<std::uint8_t,32>>& spkiPin) {
    auto tls = call.api.openTls(origin.host,leafPin);
    if (!tls || !call.active()) return {};
    std::vector<std::uint8_t> pending, token;
    bool established = false;
    for (unsigned leg = 0U; leg < 64U && call.active(); ++leg) {
        const auto step = tls->handshake(pending,token);
        if (!call.active() || step.consumed > pending.size() || token.size() > BufferLimit) return {};
        if (!token.empty() && !call.send(socket,token)) return {};
        pending.erase(pending.begin(),pending.begin()+step.consumed);
        if (step.status == Tls::Complete) { established = true; break; }
        if (step.status != Tls::Continue && step.status != Tls::NeedInput) return {};
        if (step.status == Tls::Continue && !pending.empty()) continue;
        std::array<std::uint8_t,BufferLimit> input{};
        const auto count = call.receive(socket,std::span(input).first(BufferLimit-pending.size()));
        if (!count) return {};
        pending.insert(pending.end(),input.begin(),input.begin()+count);
    }
    const WindowsDiagnosticApprovedEndpoint approved{.asciiHost=origin.host,.originFormPath="/v1/egress-probe",
        .publicSpkiSha256=spkiPin,.policyEpoch=1U};
    if (!established || !call.active() || !tls->validatePeer(approved) || !call.active()) return {};
    const auto request = "GET /v1/egress-probe HTTP/1.1\r\nHost: " + origin.authority +
        "\r\nUser-Agent: DevourVpnAgent\r\nConnection: close\r\nCache-Control: no-store\r\nPragma: no-cache\r\n\r\n";
    if (!tls->encrypt({reinterpret_cast<const std::uint8_t*>(request.data()),request.size()},token) ||
        token.empty() || token.size() > BufferLimit || !call.send(socket,token)) return {};
    std::string headers;
    for (unsigned record = 0U; record < 128U && call.active(); ++record) {
        if (!pending.empty()) {
            std::vector<std::uint8_t> plaintext;
            const auto step = tls->decrypt(pending,plaintext);
            if (!call.active() || step.consumed > pending.size() || plaintext.size() > HeaderLimit-headers.size()) return {};
            if (step.status == Tls::Complete) {
                if (!step.consumed) return {};
                headers.append(reinterpret_cast<const char*>(plaintext.data()),plaintext.size());
                pending.erase(pending.begin(),pending.begin()+step.consumed);
                if (headers.find("\r\n\r\n") != std::string::npos) return actualCountry(headers);
                if (!pending.empty()) continue;
            } else if (step.status != Tls::NeedInput) return {};
        }
        if (pending.size() == BufferLimit || headers.size() == HeaderLimit) return {};
        std::array<std::uint8_t,BufferLimit> input{};
        const auto count = call.receive(socket,std::span(input).first(BufferLimit-pending.size()));
        if (!count) return {};
        pending.insert(pending.end(),input.begin(),input.begin()+count);
    }
    return {};
}
} // namespace

std::shared_ptr<IWindowsOperatorEgressProbeNativeApi> makeWindowsOperatorEgressProbeNativeApi() {
    return std::make_shared<SystemApi>();
}

WindowsOperatorEgressObservation observeWindowsOperatorEgressProbe(const WindowsOperatorEgressProbeRequest& request,
    IWindowsOperatorEgressProbeNativeApi& api, const Clock::time_point deadline, const std::stop_token stop) noexcept {
    try {
        const auto started = api.monotonicNow();
        const auto origin = originFor(request.endpoint);
        if (!origin || stop.stop_requested() || deadline <= started || deadline-started > MaximumBudget) return {};
        const auto leaf = decodePin(request.endpoint.leafSha256), spki = decodePin(request.endpoint.spkiSha256);
        if ((!request.endpoint.leafSha256.empty() && !leaf) || (!request.endpoint.spkiSha256.empty() && !spki)) return {};
        const bool proxy = request.process || request.proxy;
        if (proxy ? (!request.process || !request.proxy || request.interfaceLuid ||
                !isValidWindowsUserspaceProxyRenderView(request.proxy->renderView())) : !request.interfaceLuid) return {};
        Call call(api,deadline,stop);
        if (proxy) {
            const auto identity = request.process->identity();
            if (!proxyOwned(request,identity)) return {};
            auto socket = api.openSocket(false);
            if (!socket || !call.active() || !connectProxy(call,*socket,request,*origin)) return {};
            auto country = requestCountry(call,*socket,*origin,leaf,spki);
            if (country.empty() || !call.active() || !proxyOwned(request,identity) ||
                !socket->peerIs("127.0.0.1",request.proxy->port) || !socket->localAddressIs("127.0.0.1")) return {};
            return {std::move(country),api.monotonicNow()};
        }
        const auto network = api.boundNetwork(request.interfaceLuid,request.dnsServers);
        if (!network || network->interfaceLuid != request.interfaceLuid || !network->interfaceIndex ||
            network->preferredLocalAddresses.empty() || network->preferredLocalAddresses.size() > 8U || !call.active()) return {};
        auto targets = origin->numeric ? std::vector<std::string>{origin->host} : api.resolveBound(*network,origin->host,call.budget);
        if (targets.empty() || targets.size() > 8U || !call.active()) return {};
        if (request.routeAdmission &&
            (!request.routeAdmission(request.interfaceLuid, origin->host, targets) || !call.active())) return {};
        for (const auto& target : targets) for (const auto& source : network->preferredLocalAddresses) {
            bool targetIpv6 = false, sourceIpv6 = false;
            if (!call.active()) return {};
            if (!numericAddress(target,&targetIpv6) || !numericAddress(source,&sourceIpv6) || targetIpv6 != sourceIpv6 ||
                !api.routeMatches(*network,source,target)) continue;
            auto socket = api.openSocket(targetIpv6);
            if (!socket || !call.active() || !socket->setInterface(network->interfaceIndex) || !socket->bindSource(source) ||
                !socket->boundInterfaceIs(network->interfaceIndex) || !socket->localAddressIs(source) ||
                !call.connect(*socket,target,origin->port)) continue;
            auto country = requestCountry(call,*socket,*origin,leaf,spki);
            if (country.empty() || !call.active() || !socket->boundInterfaceIs(network->interfaceIndex) ||
                !socket->localAddressIs(source) || !socket->peerIs(target,origin->port) ||
                !api.routeMatches(*network,source,target) || !call.active()) continue;
            return {std::move(country),api.monotonicNow()};
        }
        return {};
    } catch (...) { return {}; }
}

WindowsOperatorEgressObservation probeWindowsOperatorEgressBound(const OperatorEgressProbe& endpoint,
    const std::uint64_t interfaceLuid, const std::span<const WireGuardIpAddress> dnsServers,
    const Clock::time_point deadline, const std::stop_token stop,
    WindowsOperatorEgressRouteAdmission routeAdmission) noexcept {
    try {
        const auto api = makeWindowsOperatorEgressProbeNativeApi();
        return observeWindowsOperatorEgressProbe({.endpoint=endpoint,.interfaceLuid=interfaceLuid,
            .dnsServers={dnsServers.begin(),dnsServers.end()}, .routeAdmission=std::move(routeAdmission)},*api,deadline,stop);
    } catch (...) { return {}; }
}

WindowsOperatorEgressObservation probeWindowsOperatorEgressProxy(const OperatorEgressProbe& endpoint,
    std::shared_ptr<const IWindowsUserspaceProcessWitness> process,
    std::shared_ptr<const WindowsUserspaceProxyAccess> proxy,
    const Clock::time_point deadline, const std::stop_token stop) noexcept {
    try {
        const auto api = makeWindowsOperatorEgressProbeNativeApi();
        return observeWindowsOperatorEgressProbe({.endpoint=endpoint,.process=std::move(process),.proxy=std::move(proxy)},
            *api,deadline,stop);
    } catch (...) { return {}; }
}
} // namespace devour::agent

#endif
