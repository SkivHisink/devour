#ifdef _WIN32
#ifndef CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
#define CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
#endif
#endif

#include "agent/windows/WindowsDiagnosticNativeOperations.h"

#ifdef _WIN32

#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <iphlpapi.h>
#include <bcrypt.h>
#include <security.h>
#include <schannel.h>
#include <wincrypt.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstring>
#include <functional>
#include <limits>
#include <string_view>
#include <type_traits>
#include <utility>

namespace devour::agent {
namespace {
using Outcome = WindowsDiagnosticNativeOutcome;
using Reason = WindowsDiagnosticNativeReason;
using Evidence = WindowsDiagnosticNativeEvidence;
using Io = WindowsDiagnosticIoStatus;
using Tls = WindowsDiagnosticTlsStatus;
using Clock = std::chrono::steady_clock;
constexpr std::size_t BufferLimit = 32768;
constexpr std::size_t HeaderLimit = 8192;
constexpr auto DnsResendInterval = std::chrono::milliseconds(400);

struct Ip {
    bool ipv6{false};
    std::array<std::uint8_t, 16> bytes{};
    bool operator==(const Ip&) const noexcept = default;
};

bool number(std::string_view text, unsigned& result, unsigned maximum, int base = 10)
{
    if (text.empty() || text.size() > (base == 16 ? 4U : 3U)) return false;
    if (base == 10 && text.size() > 1 && text.front() == '0') return false;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), result, base);
    return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() && result <= maximum;
}

std::optional<Ip> parseIp(std::string_view text)
{
    if (text.empty() || text.size() > 45) return std::nullopt;
    Ip value;
    if (text.find(':') == std::string_view::npos) {
        std::size_t start = 0;
        for (unsigned i = 0; i < 4; ++i) {
            const auto next = text.find('.', start);
            if ((i == 3) != (next == std::string_view::npos)) return std::nullopt;
            const auto end = next == std::string_view::npos ? text.size() : next;
            unsigned byte = 0;
            if (!number(text.substr(start, end - start), byte, 255)) return std::nullopt;
            value.bytes[i] = static_cast<std::uint8_t>(byte);
            start = end + 1;
        }
        return value;
    }
    value.ipv6 = true;
    const auto gap = text.find("::");
    if (gap != std::string_view::npos && text.find("::", gap + 2) != std::string_view::npos) return std::nullopt;
    std::array<unsigned, 8> left{}, right{};
    unsigned leftCount = 0, rightCount = 0;
    const auto pieces = [](std::string_view part, auto& words, unsigned& count) {
        if (part.empty()) return true;
        std::size_t start = 0;
        while (start < part.size()) {
            const auto end = part.find(':', start);
            const auto length = (end == std::string_view::npos ? part.size() : end) - start;
            if (count == 8 || !number(part.substr(start, length), words[count], 65535, 16)) return false;
            ++count;
            if (end == std::string_view::npos) return true;
            start = end + 1;
            if (start == part.size()) return false;
        }
        return true;
    };
    if (gap == std::string_view::npos) {
        if (!pieces(text, left, leftCount) || leftCount != 8) return std::nullopt;
    } else {
        if (!pieces(text.substr(0, gap), left, leftCount) ||
            !pieces(text.substr(gap + 2), right, rightCount) || leftCount + rightCount >= 8) return std::nullopt;
    }
    for (unsigned i = 0; i < leftCount; ++i) {
        value.bytes[i * 2] = static_cast<std::uint8_t>(left[i] >> 8);
        value.bytes[i * 2 + 1] = static_cast<std::uint8_t>(left[i]);
    }
    for (unsigned i = 0; i < rightCount; ++i) {
        const auto slot = 8 - rightCount + i;
        value.bytes[slot * 2] = static_cast<std::uint8_t>(right[i] >> 8);
        value.bytes[slot * 2 + 1] = static_cast<std::uint8_t>(right[i]);
    }
    return value;
}

bool sameIp(const std::string& first, const std::string& second)
{
    const auto a = parseIp(first), b = parseIp(second);
    return a && b && *a == *b;
}

bool usable(const Ip& ip)
{
    if (!ip.ipv6) return ip.bytes[0] != 0 && ip.bytes[0] != 127 && ip.bytes[0] < 224 &&
        !(ip.bytes[0] == 169 && ip.bytes[1] == 254);
    const bool zero = std::all_of(ip.bytes.begin(), ip.bytes.end(), [](auto b) { return b == 0; });
    const bool loopback = std::all_of(ip.bytes.begin(), ip.bytes.end() - 1, [](auto b) { return b == 0; }) && ip.bytes.back() == 1;
    const bool mapped = std::all_of(ip.bytes.begin(), ip.bytes.begin() + 10, [](auto b) { return b == 0; }) && ip.bytes[10] == 255 && ip.bytes[11] == 255;
    return !zero && !loopback && !mapped && ip.bytes[0] != 255 &&
        !(ip.bytes[0] == 254 && (ip.bytes[1] & 192) == 128);
}

std::string formatIp(const Ip& ip)
{
    if (!ip.ipv6) return std::to_string(ip.bytes[0]) + "." + std::to_string(ip.bytes[1]) + "." +
        std::to_string(ip.bytes[2]) + "." + std::to_string(ip.bytes[3]);
    std::string result;
    constexpr char hex[] = "0123456789abcdef";
    for (unsigned i = 0; i < 8; ++i) {
        if (i) result.push_back(':');
        result.push_back(hex[ip.bytes[i * 2] >> 4]); result.push_back(hex[ip.bytes[i * 2] & 15]);
        result.push_back(hex[ip.bytes[i * 2 + 1] >> 4]); result.push_back(hex[ip.bytes[i * 2 + 1] & 15]);
    }
    return result;
}

bool within(const Ip& ip, const Ip& prefix, unsigned length)
{
    if (ip.ipv6 != prefix.ipv6 || length > (ip.ipv6 ? 128U : 32U)) return false;
    for (unsigned i = 0; i < length; ++i) {
        const auto mask = static_cast<std::uint8_t>(128U >> (i % 8));
        if ((ip.bytes[i / 8] & mask) != (prefix.bytes[i / 8] & mask)) return false;
    }
    return true;
}

bool publicResolver(const Ip& ip, const WindowsDiagnosticBoundNetwork& network)
{
    if (!usable(ip)) return false;
    if (ip.ipv6) {
        if ((ip.bytes[0] & 224) != 32 || (ip.bytes[0] == 32 && ip.bytes[1] == 1 && ip.bytes[2] == 13 && ip.bytes[3] == 184)) return false;
    } else {
        const std::array<std::pair<std::string_view, unsigned>, 12> ranges{{
            {"10.0.0.0",8},{"100.64.0.0",10},{"172.16.0.0",12},{"192.168.0.0",16},
            {"192.0.0.0",24},{"192.0.2.0",24},{"198.18.0.0",15},{"198.51.100.0",24},
            {"203.0.113.0",24},{"224.0.0.0",3},{"0.0.0.0",8},{"127.0.0.0",8}}};
        for (const auto& [prefix, bits] : ranges) if (within(ip, *parseIp(prefix), bits)) return false;
    }
    for (const auto& text : network.tunnelPrefixes) {
        const auto slash = text.find('/'); unsigned bits = 0;
        if (slash == std::string::npos || !number(std::string_view(text).substr(slash + 1), bits, 128)) return false;
        const auto prefix = parseIp(std::string_view(text).substr(0, slash));
        if (!prefix || bits > (prefix->ipv6 ? 128U : 32U) || within(ip, *prefix, bits)) return false;
    }
    return true;
}

bool validEndpoint(const WindowsDiagnosticApprovedEndpoint& endpoint)
{
    const auto& host = endpoint.asciiHost;
    if (!endpoint.policyEpoch || host.empty() || host.size() > 253 || host.front() == '.' || host.back() == '.' || parseIp(host)) return false;
    std::size_t label = 0;
    for (const unsigned char c : host) {
        if (c == '.') { if (!label || label > 63) return false; label = 0; }
        else { if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false; ++label; }
    }
    if (!label || label > 63 || endpoint.originFormPath.empty() || endpoint.originFormPath.size() > 256 || endpoint.originFormPath.front() != '/') return false;
    for (const unsigned char c : endpoint.originFormPath) if (c < 33 || c > 126 || c == '?' || c == '#' || c == '\\') return false;
    if (endpoint.requireExitRegion && (endpoint.expectedExitRegion.empty() || endpoint.expectedExitRegion.size() > 16)) return false;
    for (const unsigned char c : endpoint.expectedExitRegion) if (!((c >= 'a' && c <= 'z') || c == '-')) return false;
    return true;
}

bool recent(Clock::time_point now, Clock::time_point observed)
{
    if (observed > now) return false;
    using Rep = Clock::duration::rep; using U = std::make_unsigned_t<Rep>;
    const auto elapsed = static_cast<U>(now.time_since_epoch().count()) - static_cast<U>(observed.time_since_epoch().count());
    return elapsed <= static_cast<U>(std::chrono::duration_cast<Clock::duration>(std::chrono::seconds(3)).count());
}

bool validNetwork(const WindowsDiagnosticBoundNetwork& network, Clock::time_point now)
{
    if (!network.interfaceLuid || !network.interfaceIndex || network.interfaceIndex > 0xffffff || !network.bindingEpoch ||
        network.preferredLocalAddresses.empty() || network.preferredLocalAddresses.size() > 8 || network.approvedTunnelDns.size() > 4 ||
        network.tunnelPrefixes.size() > 8 || !recent(now, network.observedAt)) return false;
    for (const auto& text : network.preferredLocalAddresses) { const auto ip = parseIp(text); if (!ip || !usable(*ip)) return false; }
    for (const auto& text : network.approvedTunnelDns) { const auto ip = parseIp(text); if (!ip || !usable(*ip)) return false; }
    for (const auto& text : network.tunnelPrefixes) {
        const auto slash = text.find('/'); unsigned bits = 0;
        if (slash == std::string::npos || !number(std::string_view(text).substr(slash + 1), bits, 128)) return false;
        const auto ip = parseIp(std::string_view(text).substr(0, slash));
        if (!ip || bits > (ip->ipv6 ? 128U : 32U)) return false;
    }
    return true;
}

std::string lower(std::string_view value)
{
    std::string result(value);
    for (auto& c : result) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    return result;
}

void put16(std::vector<std::uint8_t>& out, unsigned value) { out.push_back(static_cast<std::uint8_t>(value >> 8)); out.push_back(static_cast<std::uint8_t>(value)); }
unsigned get16(std::span<const std::uint8_t> bytes, std::size_t at) { return (static_cast<unsigned>(bytes[at]) << 8) | bytes[at + 1]; }

std::vector<std::uint8_t> query(std::string_view host, unsigned type, std::uint16_t id)
{
    std::vector<std::uint8_t> out; out.reserve(272);
    put16(out,id); put16(out,256); put16(out,1); put16(out,0); put16(out,0); put16(out,0);
    std::size_t start = 0;
    while (start < host.size()) {
        const auto dot = host.find('.', start); const auto end = dot == std::string_view::npos ? host.size() : dot;
        out.push_back(static_cast<std::uint8_t>(end - start));
        for (std::size_t i = start; i < end; ++i) out.push_back(static_cast<std::uint8_t>(host[i]));
        start = end + 1;
    }
    out.push_back(0); put16(out,type); put16(out,1); return out;
}

bool readName(std::span<const std::uint8_t> bytes, std::size_t& cursor, std::string& name)
{
    std::size_t position = cursor; bool jumped = false; unsigned hops = 0; name.clear();
    std::array<std::size_t, 16> visited{};
    for (unsigned labels = 0; labels < 128; ++labels) {
        if (position >= bytes.size()) return false;
        const unsigned length = bytes[position];
        if ((length & 192) == 192) {
            if (position + 1 >= bytes.size() || hops == visited.size()) return false;
            const auto target = ((length & 63) << 8) | bytes[position + 1];
            if (target >= position || std::find(visited.begin(), visited.begin() + hops, target) != visited.begin() + hops) return false;
            visited[hops++] = target;
            if (!jumped) cursor = position + 2;
            jumped = true; position = target; continue;
        }
        if (length & 192) return false;
        ++position;
        if (!length) { if (!jumped) cursor = position; return name.size() <= 253; }
        if (position + length > bytes.size() || name.size() + length + (name.empty() ? 0 : 1) > 253) return false;
        if (!name.empty()) name.push_back('.');
        for (unsigned i = 0; i < length; ++i) {
            auto c = static_cast<char>(bytes[position++]);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false;
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
            name.push_back(c);
        }
    }
    return false;
}

std::vector<std::string> dnsAnswers(std::span<const std::uint8_t> bytes, std::string_view host, unsigned type, std::uint16_t id)
{
    if (bytes.size() < 12 || bytes.size() > 4096 || get16(bytes,0) != id ||
        (get16(bytes,2) & 0xf80f) != 0x8000 || (get16(bytes,2) & 0x0200) || get16(bytes,4) != 1) return {};
    const auto answers = get16(bytes,6), total = answers + get16(bytes,8) + get16(bytes,10);
    if (!answers || total > 64) return {};
    std::size_t at = 12; std::string question;
    if (!readName(bytes,at,question) || question != lower(host) || at + 4 > bytes.size() || get16(bytes,at) != type || get16(bytes,at + 2) != 1) return {};
    at += 4;
    struct Record { std::string owner, alias; std::optional<Ip> ip; };
    std::vector<Record> records; records.reserve(answers);
    for (unsigned index = 0; index < total; ++index) {
        Record record;
        if (!readName(bytes,at,record.owner) || at + 10 > bytes.size()) return {};
        const auto recordType = get16(bytes,at), recordClass = get16(bytes,at+2), length = get16(bytes,at+8);
        at += 10; const auto end = at + length;
        if (end > bytes.size()) return {};
        if (index < answers && recordClass == 1) {
            if (recordType == 5) { auto aliasAt = at; if (!readName(bytes,aliasAt,record.alias) || aliasAt != end || record.alias.empty()) return {}; }
            else if ((recordType == 1 && length == 4) || (recordType == 28 && length == 16)) {
                Ip ip; ip.ipv6 = recordType == 28; std::copy_n(bytes.begin() + at,length,ip.bytes.begin());
                if (usable(ip)) record.ip = ip;
            }
            records.push_back(std::move(record));
        }
        at = end;
    }
    if (at != bytes.size()) return {};
    std::string owner = lower(host); std::vector<std::string> visited;
    for (unsigned hop = 0; hop < 16; ++hop) {
        if (std::find(visited.begin(),visited.end(),owner) != visited.end()) return {};
        visited.push_back(owner); std::string alias; bool hasAddress = false;
        for (const auto& record : records) if (record.owner == owner) {
            if (record.ip) hasAddress = true;
            if (!record.alias.empty()) { if (!alias.empty() && alias != record.alias) return {}; alias = record.alias; }
        }
        if (!alias.empty()) { if (hasAddress) return {}; owner = std::move(alias); continue; }
        std::vector<std::string> result;
        for (const auto& record : records) if (record.owner == owner && record.ip && record.ip->ipv6 == (type == 28)) {
            const auto address = formatIp(*record.ip);
            if (std::find(result.begin(),result.end(),address) == result.end()) { if (result.size() == 8) return {}; result.push_back(address); }
        }
        return result;
    }
    return {};
}

bool headers204(std::string_view headers, const WindowsDiagnosticApprovedEndpoint& endpoint, Reason& failure)
{
    failure = Reason::Non204;
    const auto first = headers.find("\r\n");
    if (first == std::string_view::npos || first > 512 || first < 12 || headers.substr(0,12) != "HTTP/1.1 204" ||
        (first > 12 && headers[12] != ' ')) return false;
    unsigned count = 0, lengths = 0, regions = 0;
    std::size_t start = first + 2;
    while (start < headers.size()) {
        const auto end = headers.find("\r\n",start);
        if (end == std::string_view::npos) return false;
        if (end == start) {
            if (endpoint.requireExitRegion && regions != 1) { failure=Reason::ExitIdentityUnconfirmed; return false; }
            return end + 2 == headers.size();
        }
        const auto line = headers.substr(start,end-start); const auto colon = line.find(':');
        if (++count > 64 || line.size() > 512 || colon == std::string_view::npos || !colon || colon > 64) return false;
        for (const auto c : line.substr(0,colon)) if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false;
        auto value = line.substr(colon+1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
        while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
        for (const unsigned char c : value) if (c < 32 || c > 126) return false;
        const auto name = lower(line.substr(0,colon));
        if (name == "transfer-encoding") return false;
        if (name == "content-length" && (++lengths > 1 || value != "0")) return false;
        if (name == "x-devour-exit-region" && endpoint.requireExitRegion) {
            failure = Reason::ExitIdentityUnconfirmed;
            if (++regions > 1 || value != endpoint.expectedExitRegion) return false;
        }
        start = end + 2;
    }
    return false;
}

SOCKADDR_INET sockaddrFor(const Ip& ip, std::uint16_t port = 0)
{
    SOCKADDR_INET out{};
    if (ip.ipv6) { out.Ipv6.sin6_family = AF_INET6; out.Ipv6.sin6_port = htons(port); std::memcpy(&out.Ipv6.sin6_addr,ip.bytes.data(),16); }
    else { out.Ipv4.sin_family = AF_INET; out.Ipv4.sin_port = htons(port); std::memcpy(&out.Ipv4.sin_addr,ip.bytes.data(),4); }
    return out;
}

std::optional<Ip> ipForSockaddr(const sockaddr* value)
{
    if (!value) return std::nullopt;
    Ip ip;
    if (value->sa_family == AF_INET) std::memcpy(ip.bytes.data(),&reinterpret_cast<const sockaddr_in*>(value)->sin_addr,4);
    else if (value->sa_family == AF_INET6) { ip.ipv6 = true; std::memcpy(ip.bytes.data(),&reinterpret_cast<const sockaddr_in6*>(value)->sin6_addr,16); }
    else return std::nullopt;
    return ip;
}

class SystemSocket final : public IWindowsDiagnosticSocket {
public:
    SystemSocket(bool ipv6, bool datagram) : ipv6_(ipv6), datagram_(datagram) {
        WSADATA data{}; startup_ = WSAStartup(MAKEWORD(2,2),&data) == 0;
        if (!startup_) return;
        socket_ = WSASocketW(ipv6 ? AF_INET6 : AF_INET,datagram ? SOCK_DGRAM : SOCK_STREAM,datagram ? IPPROTO_UDP : IPPROTO_TCP,nullptr,0,0);
        if (socket_ == INVALID_SOCKET) return;
        event_ = WSACreateEvent(); cancel_ = CreateEventW(nullptr,TRUE,FALSE,nullptr);
        if (event_ == WSA_INVALID_EVENT || !cancel_ || WSAEventSelect(socket_,event_,FD_CONNECT|FD_READ|FD_WRITE|FD_CLOSE)) return;
        if (ipv6_) { DWORD yes = 1; if (setsockopt(socket_,IPPROTO_IPV6,IPV6_V6ONLY,reinterpret_cast<char*>(&yes),sizeof(yes))) return; }
        if (datagram_) {
            DWORD yes = 1, bytes = 0; GUID id = WSAID_WSARECVMSG;
            if (setsockopt(socket_,ipv6_ ? IPPROTO_IPV6 : IPPROTO_IP,ipv6_ ? IPV6_PKTINFO : IP_PKTINFO,reinterpret_cast<char*>(&yes),sizeof(yes)) ||
                WSAIoctl(socket_,SIO_GET_EXTENSION_FUNCTION_POINTER,&id,sizeof(id),&receiveMessage_,sizeof(receiveMessage_),&bytes,nullptr,nullptr) || !receiveMessage_) return;
        } else { linger abortive{1,0}; if (setsockopt(socket_,SOL_SOCKET,SO_LINGER,reinterpret_cast<char*>(&abortive),sizeof(abortive))) return; }
        ready_ = true;
    }
    ~SystemSocket() override { close(); if (event_ != WSA_INVALID_EVENT) WSACloseEvent(event_); if (cancel_) CloseHandle(cancel_); if (startup_) WSACleanup(); }
    bool ready() const noexcept { return ready_; }
    bool setInterface(std::uint32_t index) noexcept override {
        DWORD value = ipv6_ ? index : htonl(index);
        return index && !setsockopt(socket_,ipv6_ ? IPPROTO_IPV6 : IPPROTO_IP,ipv6_ ? IPV6_UNICAST_IF : IP_UNICAST_IF,reinterpret_cast<char*>(&value),sizeof(value));
    }
    bool bindSource(const std::string& source) noexcept override {
        try { const auto ip = parseIp(source); if (!ip || ip->ipv6 != ipv6_) return false; const auto addr = sockaddrFor(*ip);
            return !::bind(socket_,reinterpret_cast<const sockaddr*>(&addr),ipv6_ ? sizeof(sockaddr_in6) : sizeof(sockaddr_in)); } catch (...) { return false; }
    }
    bool boundInterfaceIs(std::uint32_t index) noexcept override {
        DWORD actual = 0; int bytes = sizeof(actual);
        return !getsockopt(socket_,ipv6_ ? IPPROTO_IPV6 : IPPROTO_IP,ipv6_ ? IPV6_UNICAST_IF : IP_UNICAST_IF,reinterpret_cast<char*>(&actual),&bytes) && bytes == sizeof(actual) && actual == index;
    }
    bool localAddressIs(const std::string& source) noexcept override {
        try { sockaddr_storage addr{}; int bytes = sizeof(addr); if (getsockname(socket_,reinterpret_cast<sockaddr*>(&addr),&bytes)) return false;
            const auto actual = ipForSockaddr(reinterpret_cast<sockaddr*>(&addr)), expected = parseIp(source); return actual && expected && *actual == *expected; } catch (...) { return false; }
    }
    Io connectNumeric(const std::string& target, std::uint16_t port) noexcept override {
        try { const auto ip = parseIp(target); if (!ip || ip->ipv6 != ipv6_) return Io::Failed; const auto addr = sockaddrFor(*ip,port);
            if (!::connect(socket_,reinterpret_cast<const sockaddr*>(&addr),ipv6_ ? sizeof(sockaddr_in6) : sizeof(sockaddr_in))) { connected_ = true; return Io::Complete; }
            const auto error = WSAGetLastError(); return error == WSAEWOULDBLOCK || error == WSAEINPROGRESS ? Io::WouldBlock : Io::Failed; } catch (...) { return Io::Failed; }
    }
    bool peerIs(const std::string& target, std::uint16_t port) noexcept override {
        try { sockaddr_storage addr{}; int bytes = sizeof(addr); if (getpeername(socket_,reinterpret_cast<sockaddr*>(&addr),&bytes)) return false;
            const auto actual = ipForSockaddr(reinterpret_cast<sockaddr*>(&addr)), expected = parseIp(target);
            const auto actualPort = addr.ss_family == AF_INET ? reinterpret_cast<sockaddr_in*>(&addr)->sin_port : reinterpret_cast<sockaddr_in6*>(&addr)->sin6_port;
            return actual && expected && *actual == *expected && actualPort == htons(port); } catch (...) { return false; }
    }
    WindowsDiagnosticIoTransfer send(std::span<const std::uint8_t> bytes) noexcept override {
        if (bytes.empty() || bytes.size() > BufferLimit) return {};
        const auto sent = ::send(socket_,reinterpret_cast<const char*>(bytes.data()),static_cast<int>(bytes.size()),0);
        if (sent > 0) return {Io::Complete,static_cast<std::size_t>(sent)};
        return {sent == 0 ? Io::Closed : WSAGetLastError() == WSAEWOULDBLOCK ? Io::WouldBlock : Io::Failed};
    }
    WindowsDiagnosticIoTransfer receive(std::span<std::uint8_t> bytes) noexcept override {
        try {
            if (bytes.empty() || bytes.size() > BufferLimit) return {};
            if (!datagram_) { const auto count = ::recv(socket_,reinterpret_cast<char*>(bytes.data()),static_cast<int>(bytes.size()),0);
                if (count > 0) return {Io::Complete,static_cast<std::size_t>(count)};
                return {count == 0 ? Io::Closed : WSAGetLastError() == WSAEWOULDBLOCK ? Io::WouldBlock : Io::Failed}; }
            sockaddr_storage sender{}; std::array<char,256> control{};
            WSABUF buffer{static_cast<ULONG>(bytes.size()),reinterpret_cast<char*>(bytes.data())};
            WSAMSG message{}; message.name = reinterpret_cast<sockaddr*>(&sender); message.namelen = sizeof(sender); message.lpBuffers = &buffer; message.dwBufferCount = 1;
            message.Control = {static_cast<ULONG>(control.size()),control.data()}; DWORD count = 0;
            if (receiveMessage_(socket_,&message,&count,nullptr,nullptr)) return {WSAGetLastError() == WSAEWOULDBLOCK ? Io::WouldBlock : Io::Failed};
            WindowsDiagnosticIoTransfer result{Io::Complete,count}; result.truncated = (message.dwFlags & (MSG_TRUNC|MSG_CTRUNC)) != 0;
            const auto peer = ipForSockaddr(message.name); if (!peer) return {};
            result.senderAddress = formatIp(*peer); result.senderPort = ntohs(peer->ipv6 ? reinterpret_cast<sockaddr_in6*>(&sender)->sin6_port : reinterpret_cast<sockaddr_in*>(&sender)->sin_port);
            for (auto* item = WSA_CMSG_FIRSTHDR(&message); item; item = WSA_CMSG_NXTHDR(&message,item)) {
                if (!ipv6_ && item->cmsg_level == IPPROTO_IP && item->cmsg_type == IP_PKTINFO && item->cmsg_len == WSA_CMSG_LEN(sizeof(IN_PKTINFO))) {
                    if (result.receivedInterfaceIndex) return {}; const auto* info = reinterpret_cast<const IN_PKTINFO*>(WSA_CMSG_DATA(item)); Ip local;
                    std::memcpy(local.bytes.data(),&info->ipi_addr,4); result.receivedLocalAddress = formatIp(local); result.receivedInterfaceIndex = info->ipi_ifindex;
                } else if (ipv6_ && item->cmsg_level == IPPROTO_IPV6 && item->cmsg_type == IPV6_PKTINFO && item->cmsg_len == WSA_CMSG_LEN(sizeof(IN6_PKTINFO))) {
                    if (result.receivedInterfaceIndex) return {}; const auto* info = reinterpret_cast<const IN6_PKTINFO*>(WSA_CMSG_DATA(item)); Ip local; local.ipv6 = true;
                    std::memcpy(local.bytes.data(),&info->ipi6_addr,16); result.receivedLocalAddress = formatIp(local); result.receivedInterfaceIndex = info->ipi6_ifindex;
                }
            }
            return result;
        } catch (...) { return {}; }
    }
    Io wait(bool forWrite, const WindowsDiagnosticBudget& budget) noexcept override {
        try {
            ResetEvent(cancel_); std::stop_callback callback(budget.stop,[event = cancel_] { SetEvent(event); });
            const std::array<WSAEVENT,2> events{event_,cancel_};
            for (;;) {
                const auto now = Clock::now(), deadline = (std::min)(budget.jobDeadline,budget.stageDeadline);
                if (budget.stop.stop_requested() || now >= deadline) return Io::Closed;
                // Budgets admitted by operations are <=3s. Use unsigned ticks
                // to avoid signed overflow for hostile/extreme time_points.
                using U = std::make_unsigned_t<Clock::duration::rep>;
                const auto ticks = static_cast<U>(deadline.time_since_epoch().count()) - static_cast<U>(now.time_since_epoch().count());
                const auto cap = std::chrono::duration_cast<Clock::duration>(std::chrono::seconds(3)).count();
                const auto remaining = Clock::duration(static_cast<Clock::duration::rep>((std::min)(ticks,static_cast<U>(cap))));
                const auto millis = std::chrono::duration_cast<std::chrono::milliseconds>(remaining).count();
                const DWORD timeout = static_cast<DWORD>((std::max)(std::int64_t{1},(std::min)(std::int64_t{3000},static_cast<std::int64_t>(millis) + 1)));
                const auto result = WSAWaitForMultipleEvents(2,events.data(),FALSE,timeout,FALSE);
                if (result == WSA_WAIT_EVENT_0 + 1 || result == WSA_WAIT_TIMEOUT) return Io::Closed;
                if (result != WSA_WAIT_EVENT_0) return Io::Failed;
                WSANETWORKEVENTS observed{}; if (WSAEnumNetworkEvents(socket_,event_,&observed)) return Io::Failed;
                for (unsigned i = 0; i < FD_MAX_EVENTS; ++i) if ((observed.lNetworkEvents & (1L << i)) && observed.iErrorCode[i]) return Io::Failed;
                if (observed.lNetworkEvents & FD_CONNECT) connected_ = true;
                if (observed.lNetworkEvents & FD_CLOSE) return Io::Complete;
                if (forWrite ? (observed.lNetworkEvents & (FD_WRITE|FD_CONNECT)) : (observed.lNetworkEvents & FD_READ)) return Io::Complete;
            }
        } catch (...) { return Io::Failed; }
    }
    bool connectionComplete() noexcept override { int error = 0, bytes = sizeof(error); return connected_ && !getsockopt(socket_,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&error),&bytes) && !error; }
    void close() noexcept override { if (socket_ != INVALID_SOCKET) { const auto owned = std::exchange(socket_,INVALID_SOCKET); closesocket(owned); } }
private:
    bool ipv6_, datagram_, startup_{false}, ready_{false}, connected_{false};
    SOCKET socket_{INVALID_SOCKET}; WSAEVENT event_{WSA_INVALID_EVENT}; HANDLE cancel_{nullptr}; LPFN_WSARECVMSG receiveMessage_{nullptr};
};

class SystemCertificateValidation final : public IWindowsDiagnosticCertificateValidationApi {
public:
    explicit SystemCertificateValidation(PCCERT_CONTEXT peer) : peer_(peer) {}
    ~SystemCertificateValidation() override { if (chain_) CertFreeCertificateChain(chain_); }
    bool leafTimeValid() noexcept override { return peer_ && CertVerifyTimeValidity(nullptr,peer_->pCertInfo)==0; }
    bool buildChain(std::uint32_t flags, std::string_view serverAuthOid) noexcept override {
        try {
            if (!peer_ || chain_) return false;
            std::string oid(serverAuthOid); LPSTR usage=oid.data(); CERT_CHAIN_PARA parameters{};
            parameters.cbSize=sizeof(parameters); parameters.RequestedUsage.dwType=USAGE_MATCH_TYPE_AND;
            parameters.RequestedUsage.Usage.cUsageIdentifier=1; parameters.RequestedUsage.Usage.rgpszUsageIdentifier=&usage; parameters.dwUrlRetrievalTimeout=1;
            return CertGetCertificateChain(HCCE_LOCAL_MACHINE,peer_,nullptr,peer_->hCertStore,&parameters,flags,nullptr,&chain_) && chain_;
        } catch (...) { return false; }
    }
    std::uint32_t chainTrustErrors() noexcept override { return chain_ ? chain_->TrustStatus.dwErrorStatus : UINT32_MAX; }
    std::optional<bool> chainsToPublicRoot() noexcept override {
        constexpr DWORD unavailable = CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION;
        if (!chain_ || (chainTrustErrors() & ~unavailable) != 0U || chain_->cChain != 1U ||
            !chain_->rgpChain[0]->cElement) return {};
        const auto* chain = chain_->rgpChain[0];
        const auto* root = chain->rgpElement[chain->cElement - 1U]->pCertContext;
        const auto publicRoots = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0U, 0U,
            CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG, L"AuthRoot");
        if (!publicRoots) return {};
        const auto match = CertFindCertificateInStore(publicRoots, X509_ASN_ENCODING, 0U,
            CERT_FIND_EXISTING, root, nullptr);
        const bool publicRoot = match && match->cbCertEncoded == root->cbCertEncoded &&
            std::memcmp(match->pbCertEncoded, root->pbCertEncoded, root->cbCertEncoded) == 0;
        if (match) CertFreeCertificateContext(match);
        CertCloseStore(publicRoots, 0U);
        return publicRoot;
    }
    bool verifySsl(std::string_view hostname, std::uint32_t authType, std::uint32_t policyFlags, std::uint32_t ignoreFlags, std::uint32_t& error) noexcept override {
        try {
            if (!chain_) return false;
            std::wstring name(hostname.begin(),hostname.end()); SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl{};
            ssl.cbSize=sizeof(ssl); ssl.dwAuthType=authType; ssl.fdwChecks=ignoreFlags; ssl.pwszServerName=name.data();
            CERT_CHAIN_POLICY_PARA policy{}; policy.cbSize=sizeof(policy); policy.dwFlags=policyFlags; policy.pvExtraPolicyPara=&ssl;
            CERT_CHAIN_POLICY_STATUS status{}; status.cbSize=sizeof(status);
            const bool result=CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL,chain_,&policy,&status)!=FALSE;
            error=status.dwError; return result;
        } catch (...) { return false; }
    }
    std::optional<std::array<std::uint8_t,32>> spkiSha256() noexcept override {
        try {
            DWORD size=0;
            if (!CryptEncodeObjectEx(X509_ASN_ENCODING,X509_PUBLIC_KEY_INFO,&peer_->pCertInfo->SubjectPublicKeyInfo,0,nullptr,nullptr,&size) || !size || size>BufferLimit) return {};
            std::vector<std::uint8_t> encoded(size);
            if (!CryptEncodeObjectEx(X509_ASN_ENCODING,X509_PUBLIC_KEY_INFO,&peer_->pCertInfo->SubjectPublicKeyInfo,0,nullptr,encoded.data(),&size)) return {};
            std::array<std::uint8_t,32> hash{};
            const bool okay=BCryptHash(BCRYPT_SHA256_ALG_HANDLE,nullptr,0,encoded.data(),size,hash.data(),static_cast<ULONG>(hash.size()))>=0;
            SecureZeroMemory(encoded.data(),encoded.size()); if (!okay) return {}; return hash;
        } catch (...) { return {}; }
    }
    std::optional<std::array<std::uint8_t,32>> leafSha256() noexcept override {
        if (!peer_ || !peer_->pbCertEncoded || !peer_->cbCertEncoded) return {};
        std::array<std::uint8_t,32> hash{};
        if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE,nullptr,0,peer_->pbCertEncoded,
                peer_->cbCertEncoded,hash.data(),static_cast<ULONG>(hash.size())) < 0) return {};
        return hash;
    }
    bool serverAuthUsageValid() noexcept override {
        try {
            DWORD bytes = 0;
            if (!peer_ || !CertGetEnhancedKeyUsage(peer_,0,nullptr,&bytes) ||
                bytes < sizeof(CERT_ENHKEY_USAGE) || bytes > BufferLimit) return false;
            std::vector<std::uint8_t> storage(bytes);
            auto* usage = reinterpret_cast<PCERT_ENHKEY_USAGE>(storage.data());
            if (!CertGetEnhancedKeyUsage(peer_,0,usage,&bytes)) return false;
            // An absent EKU permits all usages. An explicitly empty extension
            // must not turn into unrestricted usage.
            if (usage->cUsageIdentifier == 0)
                return GetLastError() == static_cast<DWORD>(CRYPT_E_NOT_FOUND);
            for (DWORD i = 0; i < usage->cUsageIdentifier; ++i)
                if (std::strcmp(usage->rgpszUsageIdentifier[i],szOID_PKIX_KP_SERVER_AUTH) == 0 ||
                    std::strcmp(usage->rgpszUsageIdentifier[i],szOID_ANY_ENHANCED_KEY_USAGE) == 0) return true;
            return false;
        } catch (...) { return false; }
    }
private:
    PCCERT_CONTEXT peer_; PCCERT_CHAIN_CONTEXT chain_{nullptr};
};

enum class CertificateValidationPolicy { StrictDiagnostic, TunnelHealthProbe, StandbyHealthProbe, OperatorEgressProbe };

class SystemTls final : public IWindowsDiagnosticTlsContext {
public:
    explicit SystemTls(const std::string& host,
        const CertificateValidationPolicy certificatePolicy = CertificateValidationPolicy::StrictDiagnostic,
        std::optional<std::array<std::uint8_t,32>> leafPin = {})
        : hostname_(host), wideHost_(host.begin(),host.end()), certificatePolicy_(certificatePolicy), leafPin_(std::move(leafPin)) {
        SecInvalidateHandle(&credentials_); SecInvalidateHandle(&contextHandle_);
        SCHANNEL_CRED policy{};
        policy.dwVersion = SCHANNEL_CRED_VERSION;
        policy.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        policy.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS |
            SCH_CRED_CACHE_ONLY_URL_RETRIEVAL_ON_CREATE | SCH_USE_STRONG_CRYPTO;
        TimeStamp expiry{};
        credential_ = AcquireCredentialsHandleW(nullptr, const_cast<wchar_t*>(UNISP_NAME_W),
            SECPKG_CRED_OUTBOUND, nullptr, &policy, nullptr, nullptr, &credentials_, &expiry) == SEC_E_OK;
    }
    ~SystemTls() override { if (context_) DeleteSecurityContext(&contextHandle_); if (credential_) FreeCredentialsHandle(&credentials_); }
    bool ready() const noexcept { return credential_; }
    WindowsDiagnosticTlsTransfer handshake(std::span<const std::uint8_t> input, std::vector<std::uint8_t>& output) noexcept override {
        try {
            output.clear();
            std::array<SecBuffer,2> incoming{{{static_cast<unsigned long>(input.size()),SECBUFFER_TOKEN,const_cast<std::uint8_t*>(input.data())},{0,SECBUFFER_EMPTY,nullptr}}};
            SecBufferDesc inputDesc{SECBUFFER_VERSION,2,incoming.data()};
            std::array<SecBuffer, 2U> outgoing{{{0, SECBUFFER_TOKEN, nullptr}, {0, SECBUFFER_ALERT, nullptr}}};
            struct ContextBuffers {
                std::array<SecBuffer, 2U>& values;
                ~ContextBuffers() {
                    if (values[0].pvBuffer) FreeContextBuffer(values[0].pvBuffer);
                    if (values[1].pvBuffer && values[1].pvBuffer != values[0].pvBuffer)
                        FreeContextBuffer(values[1].pvBuffer);
                }
            } contextBuffers{outgoing};
            SecBufferDesc outputDesc{SECBUFFER_VERSION, 2U, outgoing.data()};
            ULONG attributes = 0; TimeStamp expiry{};
            const auto status = InitializeSecurityContextW(&credentials_,context_ ? &contextHandle_ : nullptr,wideHost_.data(),
                ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY | ISC_REQ_REPLAY_DETECT |
                ISC_REQ_SEQUENCE_DETECT | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION,
                0,SECURITY_NATIVE_DREP,input.empty() ? nullptr : &inputDesc,0,&contextHandle_,&outputDesc,&attributes,&expiry);
            if (SecIsValidHandle(&contextHandle_)) context_ = true;
            if (status == SEC_E_INCOMPLETE_MESSAGE) return {Tls::NeedInput,0};
            if (status != SEC_I_CONTINUE_NEEDED && status != SEC_E_OK)
                return {Tls::Failed, 0U, static_cast<std::uint32_t>(status)};
            const auto& token = outgoing[0];
            // A complete client handshake may have no output token.
            if (token.cbBuffer > BufferLimit || (token.cbBuffer && !token.pvBuffer))
                return {Tls::Failed, 0U, ERROR_INVALID_DATA};
            std::size_t consumed = input.size();
            for (const auto& item : incoming) if (item.BufferType == SECBUFFER_EXTRA) {
                if (item.cbBuffer > consumed) return {Tls::Failed, 0U, ERROR_INVALID_DATA};
                consumed -= item.cbBuffer;
            }
            if (token.cbBuffer) {
                const auto* begin = static_cast<const std::uint8_t*>(token.pvBuffer);
                output.assign(begin, begin + token.cbBuffer);
            }
            if (status == SEC_I_CONTINUE_NEEDED) return {Tls::Continue,consumed};
            const ULONG required = ISC_RET_CONFIDENTIALITY|ISC_RET_INTEGRITY|ISC_RET_STREAM;
            if ((attributes & required) != required) {
                output.clear();
                return {Tls::Failed, 0U, ERROR_ACCESS_DENIED};
            }
            SecPkgContext_ConnectionInfo info{};
            const auto connection = QueryContextAttributesW(&contextHandle_, SECPKG_ATTR_CONNECTION_INFO, &info);
            if (connection != SEC_E_OK || info.dwProtocol != SP_PROT_TLS1_2_CLIENT || info.dwCipherStrength < 128 ||
                QueryContextAttributesW(&contextHandle_,SECPKG_ATTR_STREAM_SIZES,&sizes_) != SEC_E_OK ||
                static_cast<std::uint64_t>(sizes_.cbHeader) + sizes_.cbTrailer > BufferLimit || !sizes_.cbMaximumMessage) {
                output.clear();
                return {Tls::Failed, 0U, connection != SEC_E_OK ? static_cast<std::uint32_t>(connection)
                    : static_cast<std::uint32_t>(SEC_E_ALGORITHM_MISMATCH)};
            }
            complete_ = true; return {Tls::Complete,consumed};
        } catch (...) { output.clear(); return {}; }
    }
    bool validatePeer(const WindowsDiagnosticApprovedEndpoint& endpoint) noexcept override {
        try {
            validated_ = false; if (!complete_ || endpoint.asciiHost != hostname_) return false;
            PCCERT_CONTEXT peer = nullptr;
            if (QueryContextAttributesW(&contextHandle_,SECPKG_ATTR_REMOTE_CERT_CONTEXT,&peer) != SEC_E_OK || !peer) return false;
            struct PeerOwner { PCCERT_CONTEXT value; ~PeerOwner() { CertFreeCertificateContext(value); } } peerOwner{peer};
            SystemCertificateValidation validation(peer);
            if (certificatePolicy_ == CertificateValidationPolicy::StandbyHealthProbe) {
                standbyPeer_ = classifyWindowsStandbyTlsPeer(validation, endpoint);
                validated_ = standbyPeer_ == WindowsStandbyTlsPeer::Public;
                return validated_;
            }
            validated_ = certificatePolicy_ == CertificateValidationPolicy::OperatorEgressProbe
                ? windowsOperatorEgressProbeValidateServerCertificate(validation,endpoint,leafPin_)
                : certificatePolicy_ == CertificateValidationPolicy::TunnelHealthProbe
                ? windowsTunnelProbeValidateServerCertificate(validation,endpoint)
                : windowsDiagnosticValidateServerCertificate(validation,endpoint);
            return validated_;
        } catch (...) { return false; }
    }
    bool peerIntercepted() noexcept override {
        try {
            if (certificatePolicy_ != CertificateValidationPolicy::StandbyHealthProbe) return false;
            if (!standbyPeer_ && context_) {
                // Schannel can expose the peer on some handshake failures.
                // A socket error or missing certificate cannot identify a CA.
                const WindowsDiagnosticApprovedEndpoint endpoint{
                    .asciiHost = hostname_, .originFormPath = "/", .policyEpoch = 1U};
                PCCERT_CONTEXT peer = nullptr;
                if (QueryContextAttributesW(&contextHandle_, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &peer) == SEC_E_OK && peer) {
                    struct PeerOwner { PCCERT_CONTEXT value; ~PeerOwner() { CertFreeCertificateContext(value); } } owner{peer};
                    SystemCertificateValidation validation(peer);
                    standbyPeer_ = classifyWindowsStandbyTlsPeer(validation, endpoint);
                }
            }
            return standbyPeer_ == WindowsStandbyTlsPeer::Intercepted;
        } catch (...) { return false; }
    }
    bool encrypt(std::span<const std::uint8_t> input, std::vector<std::uint8_t>& output) noexcept override {
        try {
            if (!validated_ || input.empty() || input.size() > sizes_.cbMaximumMessage || sizes_.cbHeader + input.size() + sizes_.cbTrailer > BufferLimit) return false;
            output.assign(sizes_.cbHeader + input.size() + sizes_.cbTrailer,0);
            std::copy(input.begin(),input.end(),output.begin() + sizes_.cbHeader);
            std::array<SecBuffer,4> buffers{{{sizes_.cbHeader,SECBUFFER_STREAM_HEADER,output.data()},
                {static_cast<ULONG>(input.size()),SECBUFFER_DATA,output.data() + sizes_.cbHeader},
                {sizes_.cbTrailer,SECBUFFER_STREAM_TRAILER,output.data() + sizes_.cbHeader + input.size()}, {0,SECBUFFER_EMPTY,nullptr}}};
            SecBufferDesc message{SECBUFFER_VERSION,4,buffers.data()};
            if (EncryptMessage(&contextHandle_,0,&message,0) != SEC_E_OK) return false;
            output.resize(buffers[0].cbBuffer + buffers[1].cbBuffer + buffers[2].cbBuffer); return true;
        } catch (...) { output.clear(); return false; }
    }
    WindowsDiagnosticTlsTransfer decrypt(std::span<const std::uint8_t> input, std::vector<std::uint8_t>& plaintext) noexcept override {
        try {
            plaintext.clear(); if (!validated_ || input.empty() || input.size() > BufferLimit) return {};
            std::vector<std::uint8_t> scratch(input.begin(),input.end());
            std::array<SecBuffer,4> buffers{{{static_cast<ULONG>(scratch.size()),SECBUFFER_DATA,scratch.data()}, {0,SECBUFFER_EMPTY,nullptr},{0,SECBUFFER_EMPTY,nullptr},{0,SECBUFFER_EMPTY,nullptr}}};
            SecBufferDesc message{SECBUFFER_VERSION,4,buffers.data()};
            const auto status = DecryptMessage(&contextHandle_,&message,0,nullptr);
            if (status == SEC_E_INCOMPLETE_MESSAGE) return {Tls::NeedInput,0};
            if (status == SEC_I_CONTEXT_EXPIRED) return {Tls::Closed,0};
            if (status != SEC_E_OK) return {}; // includes renegotiation: no unvalidated retry
            std::size_t consumed = input.size();
            for (const auto& buffer : buffers) {
                if (buffer.BufferType == SECBUFFER_EXTRA) { if (buffer.cbBuffer > input.size()) return {}; consumed -= buffer.cbBuffer; }
                if (buffer.BufferType == SECBUFFER_DATA) {
                    const auto* begin = static_cast<const std::uint8_t*>(buffer.pvBuffer);
                    if (begin < scratch.data() || begin > scratch.data() + scratch.size() || buffer.cbBuffer > static_cast<std::size_t>(scratch.data() + scratch.size() - begin) || buffer.cbBuffer > HeaderLimit) return {};
                    plaintext.assign(begin,begin + buffer.cbBuffer);
                }
            }
            SecureZeroMemory(scratch.data(),scratch.size()); return {Tls::Complete,consumed};
        } catch (...) { plaintext.clear(); return {}; }
    }
private:
    std::string hostname_; std::wstring wideHost_; CredHandle credentials_{}; CtxtHandle contextHandle_{}; SecPkgContext_StreamSizes sizes_{};
    CertificateValidationPolicy certificatePolicy_;
    std::optional<std::array<std::uint8_t,32>> leafPin_;
    std::optional<WindowsStandbyTlsPeer> standbyPeer_;
    bool credential_{false}, context_{false}, complete_{false}, validated_{false};
};

class SystemPlatform final : public IWindowsDiagnosticNativePlatform {
public:
    WindowsDiagnosticNativeCapabilities capabilities() const noexcept override { return {true,true,true}; }
    std::unique_ptr<IWindowsDiagnosticSocket> openSocket(bool ipv6, bool datagram) noexcept override {
        try { auto socket = std::make_unique<SystemSocket>(ipv6,datagram); if (!socket->ready()) return {}; return socket; } catch (...) { return {}; }
    }
    bool routeMatches(std::uint64_t interfaceLuid, std::uint32_t interfaceIndex, const std::string& source, const std::string& target) noexcept override {
        try {
            const auto local = parseIp(source), remote = parseIp(target); if (!local || !remote || local->ipv6 != remote->ipv6 || !interfaceLuid) return false;
            NET_LUID luid{}; luid.Value = interfaceLuid; NET_IFINDEX currentIndex = 0;
            if (ConvertInterfaceLuidToIndex(&luid,&currentIndex) != NO_ERROR || currentIndex != interfaceIndex) return false;
            const auto from = sockaddrFor(*local), to = sockaddrFor(*remote); SOCKADDR_INET actual{}; MIB_IPFORWARD_ROW2 route{};
            MIB_UNICASTIPADDRESS_ROW assigned{}; InitializeUnicastIpAddressEntry(&assigned); assigned.InterfaceLuid = luid; assigned.Address = from;
            if (GetUnicastIpAddressEntry(&assigned) != NO_ERROR || assigned.DadState != IpDadStatePreferred) return false;
            if (GetBestRoute2(&luid,0,&from,&to,0,&route,&actual) != NO_ERROR || route.InterfaceLuid.Value != interfaceLuid) return false;
            const auto bestSource = ipForSockaddr(reinterpret_cast<const sockaddr*>(&actual)); return bestSource && *bestSource == *local;
        } catch (...) { return false; }
    }
    bool randomTransactionId(std::uint16_t& value) noexcept override { return BCryptGenRandom(nullptr,reinterpret_cast<PUCHAR>(&value),sizeof(value),BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0; }
    std::unique_ptr<IWindowsDiagnosticTlsContext> openTls(const std::string& host) noexcept override {
        try { auto context = std::make_unique<SystemTls>(host); if (!context->ready()) return {}; return context; } catch (...) { return {}; }
    }
};
} // namespace

bool windowsDiagnosticValidateServerCertificate(IWindowsDiagnosticCertificateValidationApi& api,
    const WindowsDiagnosticApprovedEndpoint& endpoint) noexcept {
    try {
        if (!validEndpoint(endpoint) || !api.leafTimeValid()) return false;
        constexpr DWORD flags=CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL|CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY|
            CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT|CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
        if (!api.buildChain(flags,szOID_PKIX_KP_SERVER_AUTH) || api.chainTrustErrors()!=0) return false;
        std::uint32_t error=UINT32_MAX;
        if (!api.verifySsl(endpoint.asciiHost,AUTHTYPE_SERVER,0,0,error) || error!=0) return false;
        if (endpoint.publicSpkiSha256) {
            const auto hash=api.spkiSha256(); if (!hash) return false;
            unsigned difference=0; for (unsigned i=0;i<hash->size();++i) difference|=(*hash)[i]^(*endpoint.publicSpkiSha256)[i];
            if (difference) return false;
        }
        return true;
    } catch (...) { return false; }
}

std::shared_ptr<IWindowsDiagnosticNativePlatform> makeWindowsDiagnosticSystemNativePlatform() { return std::make_shared<SystemPlatform>(); }

bool windowsTunnelProbeValidateServerCertificate(IWindowsDiagnosticCertificateValidationApi& api,
    const WindowsDiagnosticApprovedEndpoint& endpoint) noexcept {
    try {
        if (!validEndpoint(endpoint) || !api.leafTimeValid()) return false;
        constexpr DWORD flags=CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL|CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY|
            CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT|CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
        if (!api.buildChain(flags,szOID_PKIX_KP_SERVER_AUTH)) return false;
        // CRL/OCSP cache absence says nothing about tunnel connectivity. Keep
        // checking cached revocation and reject every other trust error.
        constexpr DWORD unavailable = CERT_TRUST_REVOCATION_STATUS_UNKNOWN|CERT_TRUST_IS_OFFLINE_REVOCATION;
        if ((api.chainTrustErrors() & ~unavailable) != 0U) return false;
        std::uint32_t error=UINT32_MAX;
        if (!api.verifySsl(endpoint.asciiHost,AUTHTYPE_SERVER,
                CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS,0U,error) || error!=0U) return false;
        if (endpoint.publicSpkiSha256) {
            const auto hash=api.spkiSha256(); if (!hash) return false;
            unsigned difference=0; for (unsigned i=0;i<hash->size();++i) difference|=(*hash)[i]^(*endpoint.publicSpkiSha256)[i];
            if (difference) return false;
        }
        return true;
    } catch (...) { return false; }
}

WindowsStandbyTlsPeer classifyWindowsStandbyTlsPeer(IWindowsDiagnosticCertificateValidationApi& api,
    const WindowsDiagnosticApprovedEndpoint& endpoint) noexcept {
    const bool validOrigin = windowsTunnelProbeValidateServerCertificate(api, endpoint);
    const auto publicRoot = api.chainsToPublicRoot();
    if (publicRoot == false) return WindowsStandbyTlsPeer::Intercepted;
    return validOrigin && publicRoot == true ? WindowsStandbyTlsPeer::Public : WindowsStandbyTlsPeer::Rejected;
}

std::unique_ptr<IWindowsDiagnosticTlsContext> makeWindowsTunnelProbeSystemTls(const std::string& host, const bool standby) noexcept {
    try {
        auto context = std::make_unique<SystemTls>(host, standby ?
            CertificateValidationPolicy::StandbyHealthProbe : CertificateValidationPolicy::TunnelHealthProbe);
        if (!context->ready()) return {};
        return context;
    } catch (...) { return {}; }
}

bool windowsOperatorEgressProbeValidateServerCertificate(IWindowsDiagnosticCertificateValidationApi& api,
    const WindowsDiagnosticApprovedEndpoint& endpoint,
    const std::optional<std::array<std::uint8_t,32>>& leafPin) noexcept {
    try {
        if (!leafPin && !endpoint.publicSpkiSha256) return windowsTunnelProbeValidateServerCertificate(api,endpoint);
        if (endpoint.asciiHost.empty() || !api.leafTimeValid() || !api.serverAuthUsageValid()) return false;
        unsigned difference = 0;
        if (leafPin) {
            const auto actual = api.leafSha256();
            if (!actual) return false;
            for (std::size_t i = 0; i < actual->size(); ++i) difference |= (*actual)[i] ^ (*leafPin)[i];
            if (difference) return false;
        }
        if (endpoint.publicSpkiSha256) {
            const auto spki = api.spkiSha256();
            if (!spki) return false;
            for (std::size_t i = 0; i < spki->size(); ++i) difference |= (*spki)[i] ^ (*endpoint.publicSpkiSha256)[i];
        }
        if (difference) return false;
        constexpr DWORD flags = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL|CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY|
            CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT|CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
        if (!api.buildChain(flags,szOID_PKIX_KP_SERVER_AUTH)) return false;
        // A signed pin replaces CA/name authority, as in the existing client
        // API transport. It never replaces time, EKU, signatures, constraints
        // or cached evidence of revocation. No certificate URL is fetched.
        constexpr DWORD allowed = CERT_TRUST_IS_UNTRUSTED_ROOT|CERT_TRUST_IS_PARTIAL_CHAIN|
            CERT_TRUST_REVOCATION_STATUS_UNKNOWN|CERT_TRUST_IS_OFFLINE_REVOCATION;
        return (api.chainTrustErrors() & ~allowed) == 0U;
    } catch (...) { return false; }
}

std::unique_ptr<IWindowsDiagnosticTlsContext> makeWindowsOperatorEgressProbeSystemTls(
    const std::string& host, const std::optional<std::array<std::uint8_t,32>>& leafPin) noexcept {
    try {
        auto context = std::make_unique<SystemTls>(host,CertificateValidationPolicy::OperatorEgressProbe,leafPin);
        if (!context->ready()) return {};
        return context;
    } catch (...) { return {}; }
}

struct WindowsDiagnosticNativeOperations::Implementation {
    struct Active { std::stop_source stop; std::atomic<WindowsDiagnosticNativeDrainState> drain{WindowsDiagnosticNativeDrainState::Running}; };
    std::shared_ptr<IWindowsDiagnosticNativePlatform> platform;
    std::shared_ptr<IWindowsDiagnosticSteadyClock> clock;
    std::atomic<std::shared_ptr<Active>> active;
    Implementation(std::shared_ptr<IWindowsDiagnosticNativePlatform> p, std::shared_ptr<IWindowsDiagnosticSteadyClock> c) : platform(std::move(p)), clock(std::move(c)) {}

    struct Call {
        Implementation& owner; std::shared_ptr<Active> state; WindowsDiagnosticBudget budget; Clock::time_point started; bool actuallyStarted{false}, anyPacket{false};
        Reason unavailable{Reason::BindingUnproven};
        std::unique_ptr<std::stop_callback<std::function<void()>>> callback;
        explicit Call(Implementation& value, const WindowsDiagnosticBudget& requested) : owner(value), budget(requested), started(value.clock->now()) {
            auto candidate = std::make_shared<Active>(); std::shared_ptr<Active> empty;
            if (!owner.active.compare_exchange_strong(empty,candidate)) return;
            state = std::move(candidate);
            try {
                callback = std::make_unique<std::stop_callback<std::function<void()>>>(requested.stop,[held=state]{ held->drain.store(WindowsDiagnosticNativeDrainState::Quarantined); held->stop.request_stop(); });
            } catch (...) {
                auto held=state; owner.active.compare_exchange_strong(held,{}); state.reset(); throw;
            }
            budget.stop = state->stop.get_token();
        }
        ~Call() { callback.reset(); if (state) { state->drain.store(WindowsDiagnosticNativeDrainState::Quiescent); auto held=state; owner.active.compare_exchange_strong(held,{}); } }
        bool allowed() const noexcept { return state && !budget.stop.stop_requested() && owner.clock->now() < (std::min)(budget.jobDeadline,budget.stageDeadline); }
        WindowsDiagnosticNativeVerdict finish(Outcome outcome, Reason reason, Evidence evidence = Evidence::None) const noexcept {
            if (!state) { outcome=Outcome::Skipped; reason=Reason::Busy; evidence=Evidence::None; }
            else if (budget.stop.stop_requested()) { outcome=Outcome::Cancelled; reason=Reason::UserCancelled; evidence=Evidence::None; }
            else if (owner.clock->now() >= (std::min)(budget.jobDeadline,budget.stageDeadline)) { outcome=Outcome::TimedOut; reason=Reason::Deadline; evidence=Evidence::None; }
            return {outcome,reason,evidence,windowsDiagnosticSteadyNanoseconds(started),windowsDiagnosticSteadyNanoseconds(owner.clock->now()),actuallyStarted};
        }
        bool admit(const WindowsDiagnosticBoundNetwork& network, const WindowsDiagnosticApprovedEndpoint& endpoint) const {
            if (!allowed() || !validNetwork(network,started) || !validEndpoint(endpoint)) return false;
            const auto deadline = (std::min)(budget.jobDeadline,budget.stageDeadline);
            using U = std::make_unsigned_t<Clock::duration::rep>;
            const auto distance = static_cast<U>(deadline.time_since_epoch().count()) - static_cast<U>(started.time_since_epoch().count());
            return distance <= static_cast<U>(std::chrono::duration_cast<Clock::duration>(std::chrono::seconds(3)).count());
        }
    };

    std::unique_ptr<IWindowsDiagnosticSocket> connect(Call& call, const WindowsDiagnosticBoundNetwork& network, const std::string& source, const std::string& target, bool datagram) {
        if (!call.allowed()) return {};
        call.actuallyStarted = true;
        if (!platform->routeMatches(network.interfaceLuid,network.interfaceIndex,source,target) || !call.allowed()) return {};
        const auto ip = parseIp(source);
        auto socket = platform->openSocket(ip->ipv6,datagram);
        if (!socket) call.unavailable=Reason::NativeUnavailable;
        if (!socket || !call.allowed() || !socket->setInterface(network.interfaceIndex) || !call.allowed() ||
            !socket->bindSource(source) || !call.allowed() || !socket->boundInterfaceIs(network.interfaceIndex) ||
            !socket->localAddressIs(source) || !call.allowed()) return {};
        auto result = socket->connectNumeric(target,datagram ? 53 : 443);
        if (!call.allowed()) return {};
        if (result == Io::WouldBlock) { result = socket->wait(true,call.budget); if (!call.allowed() || result != Io::Complete || !socket->connectionComplete()) return {}; }
        else if (result != Io::Complete || !socket->connectionComplete()) return {};
        if (!socket->boundInterfaceIs(network.interfaceIndex) || !socket->localAddressIs(source) || !socket->peerIs(target,datagram ? 53 : 443) ||
            !platform->routeMatches(network.interfaceLuid,network.interfaceIndex,source,target) || !call.allowed()) return {};
        return socket;
    }

    bool sendAll(Call& call, IWindowsDiagnosticSocket& socket, std::span<const std::uint8_t> bytes, bool datagram = false) {
        std::size_t offset = 0;
        for (std::size_t attempt=0; attempt<BufferLimit+128 && offset < bytes.size() && call.allowed();++attempt) {
            const auto transfer = socket.send(bytes.subspan(offset));
            if (!call.allowed()) return false;
            if (transfer.status == Io::WouldBlock) { if (socket.wait(true,call.budget) != Io::Complete) return false; continue; }
            if (transfer.status != Io::Complete || !transfer.bytes || transfer.bytes > bytes.size()-offset || (datagram && transfer.bytes != bytes.size())) return false;
            call.anyPacket=true;
            offset += transfer.bytes;
        }
        return offset == bytes.size() && call.allowed();
    }

    // With quietUntil, WouldBlock reports silence up to that moment while the
    // call itself still has time.
    WindowsDiagnosticIoTransfer receive(Call& call, IWindowsDiagnosticSocket& socket, std::span<std::uint8_t> out,
        const std::optional<Clock::time_point> quietUntil = std::nullopt) {
        auto budget = call.budget;
        if (quietUntil) budget.stageDeadline = (std::min)(budget.stageDeadline,*quietUntil);
        for (unsigned attempt=0;attempt<128 && call.allowed();++attempt) {
            auto transfer = socket.receive(out);
            if (!call.allowed()) return {};
            if (transfer.status == Io::WouldBlock) {
                const auto waited = socket.wait(false,budget);
                if (waited == Io::Complete) continue;
                if (quietUntil && waited == Io::Closed && call.allowed()) return {Io::WouldBlock};
                return {};
            }
            if (transfer.bytes > out.size()) return {};
            return transfer;
        }
        return {};
    }

    std::vector<std::string> dns(Call& call, const WindowsDiagnosticBoundNetwork& network,
        const WindowsDiagnosticApprovedEndpoint& endpoint, bool egress,
        std::span<const std::string_view> expectedAnswers = {}) {
        for (const auto& resolver : network.approvedTunnelDns) {
            const auto target = parseIp(resolver); if (egress && !publicResolver(*target,network)) continue;
            for (const auto& source : network.preferredLocalAddresses) {
                if (parseIp(source)->ipv6 != target->ipv6 || !call.allowed()) continue;
                auto socket = connect(call,network,source,resolver,true); if (!socket) continue;
                std::vector<std::string> addresses; std::array<std::uint16_t,2> ids{};
                std::array<std::vector<std::uint8_t>,2> packets;
                const unsigned questions = egress ? 1U : 2U;
                for (unsigned q=0;q<questions;++q) {
                    if (!call.allowed() || !platform->randomTransactionId(ids[q]) || !call.allowed() || (q && ids[q]==ids[0])) return {};
                    packets[q] = query(endpoint.asciiHost,q ? 28U : 1U,ids[q]);
                    if (!sendAll(call,*socket,packets[q],true)) return {};
                }
                auto resendAt = clock->now() + DnsResendInterval;
                std::array<std::uint8_t,4096> answer{};
                // A/AAAA share a deadline and are issued before waiting. A
                // usable family does not wait for the absent other family.
                for (unsigned attempt=0; attempt<16 && call.allowed(); ++attempt) {
                    const auto transfer = receive(call,*socket,answer,resendAt);
                    if (transfer.status == Io::WouldBlock) {
                        // One lost datagram must not decide the whole check.
                        // The same transaction is repeated inside its deadline.
                        bool resent = true;
                        for (unsigned q=0;q<questions && resent;++q) resent = sendAll(call,*socket,packets[q],true);
                        if (!resent) break;
                        resendAt = clock->now() + DnsResendInterval;
                        continue;
                    }
                    if (transfer.status != Io::Complete || !transfer.bytes) break;
                    if (transfer.truncated || transfer.receivedInterfaceIndex != network.interfaceIndex ||
                        !sameIp(transfer.receivedLocalAddress,source) || !sameIp(transfer.senderAddress,resolver) || transfer.senderPort != 53) continue;
                    for (unsigned q=0;q<questions;++q) {
                        const auto found = dnsAnswers(std::span<const std::uint8_t>(answer).first(transfer.bytes),endpoint.asciiHost,q ? 28U : 1U,ids[q]);
                        for (const auto& ip : found) {
                            // A fast answer for an unavailable local family
                            // must leave the sibling question pending. This is
                            // especially important for IPv4-only standby TUNs.
                            const auto answerAddress = parseIp(ip);
                            if (!egress && (!answerAddress || std::none_of(network.preferredLocalAddresses.begin(),
                                    network.preferredLocalAddresses.end(),[&](const auto& local) {
                                        const auto available = parseIp(local);
                                        return available && available->ipv6 == answerAddress->ipv6;
                                    }))) continue;
                            if (std::find(addresses.begin(),addresses.end(),ip)==addresses.end()) {
                                if (addresses.size()==8) return {};
                                addresses.push_back(ip);
                            }
                        }
                    }
                    if (!addresses.empty()) break;
                }
                if (!expectedAnswers.empty() && std::ranges::any_of(addresses, [&](const auto& address) {
                        return std::ranges::find(expectedAnswers, address) == expectedAnswers.end();
                    })) continue;
                if (!addresses.empty() && call.allowed() && socket->boundInterfaceIs(network.interfaceIndex) && socket->localAddressIs(source) && socket->peerIs(resolver,53) &&
                    platform->routeMatches(network.interfaceLuid,network.interfaceIndex,source,resolver) && call.allowed()) return addresses;
            }
        }
        return {};
    }
};

WindowsDiagnosticNativeOperations::WindowsDiagnosticNativeOperations(std::shared_ptr<IWindowsDiagnosticNativePlatform> platform, std::shared_ptr<IWindowsDiagnosticSteadyClock> clock)
    : implementation_(std::make_shared<Implementation>(std::move(platform),std::move(clock))) {}
WindowsDiagnosticNativeOperations::~WindowsDiagnosticNativeOperations() = default;

WindowsDiagnosticNativeCapabilities WindowsDiagnosticNativeOperations::capabilities() const noexcept {
    return implementation_->platform && implementation_->clock ? implementation_->platform->capabilities() : WindowsDiagnosticNativeCapabilities{};
}

WindowsDiagnosticResolvedAddresses WindowsDiagnosticNativeOperations::resolve(const WindowsDiagnosticBoundNetwork& network, const WindowsDiagnosticApprovedEndpoint& endpoint, const WindowsDiagnosticBudget& budget) noexcept {
    WindowsDiagnosticResolvedAddresses result;
    try {
        const auto owner = implementation_; if (!owner->platform || !owner->clock || !capabilities().boundDns) return result;
        Implementation::Call call(*owner,budget); if (!call.admit(network,endpoint)) { result.verdict=call.finish(Outcome::Skipped,Reason::BindingUnproven); return result; }
        result.addresses = owner->dns(call,network,endpoint,false);
        result.verdict = call.finish(result.addresses.empty() ? (call.anyPacket ? Outcome::Failed : Outcome::Skipped) : Outcome::Passed,
            result.addresses.empty() ? (call.anyPacket ? Reason::DnsUnanswered : call.unavailable) : Reason::None,result.addresses.empty() ? Evidence::None : Evidence::BoundDns);
        if (result.verdict.outcome != Outcome::Passed) result.addresses.clear();
        result.endpointEpoch=endpoint.policyEpoch; result.bindingEpoch=network.bindingEpoch; result.observedAt=owner->clock->now(); return result;
    } catch (...) { return {}; }
}

WindowsDiagnosticNativeVerdict WindowsDiagnosticNativeOperations::proveUdpEgress(const WindowsDiagnosticBoundNetwork& network, const WindowsDiagnosticApprovedEndpoint& endpoint, const WindowsDiagnosticBudget& budget) noexcept {
    try {
        const auto owner=implementation_; if (!owner->platform || !owner->clock || !capabilities().boundUdpEgress) return {};
        Implementation::Call call(*owner,budget); if (!call.admit(network,endpoint)) return call.finish(Outcome::Skipped,Reason::BindingUnproven);
        const bool eligible=std::any_of(network.approvedTunnelDns.begin(),network.approvedTunnelDns.end(),[&](const auto& text){return publicResolver(*parseIp(text),network);});
        if (!eligible) return call.finish(Outcome::Skipped,Reason::PrerequisiteUnavailable);
        const auto found=owner->dns(call,network,endpoint,true);
        return call.finish(found.empty() ? (call.anyPacket ? Outcome::Failed : Outcome::Skipped) : Outcome::Passed,
            found.empty() ? (call.anyPacket ? Reason::DnsUnanswered : call.unavailable) : Reason::None,found.empty() ? Evidence::None : Evidence::BoundEgress);
    } catch (...) { return {}; }
}

WindowsDiagnosticNativeVerdict WindowsDiagnosticNativeOperations::proveStandbyUdpEgress(
    const WindowsDiagnosticBoundNetwork& network, const WindowsDiagnosticBudget& budget) noexcept {
    try {
        const auto owner = implementation_;
        if (!owner->platform || !owner->clock || !capabilities().boundUdpEgress) return {};
        Implementation::Call call(*owner, budget);
        // The advertised Google Public DNS addresses corroborate the answer.
        // Only the profile's off-link public resolvers are queried.
        const WindowsDiagnosticApprovedEndpoint endpoint{
            .asciiHost = "dns.google", .originFormPath = "/", .policyEpoch = 1U};
        constexpr std::array<std::string_view, 2U> expected{"8.8.8.8", "8.8.4.4"};
        if (network.tunnelPrefixes.empty() || !call.admit(network, endpoint))
            return call.finish(Outcome::Skipped, Reason::BindingUnproven);
        const auto found = owner->dns(call, network, endpoint, true, expected);
        if (found.empty()) return call.finish(call.anyPacket ? Outcome::Failed : Outcome::Skipped,
            call.anyPacket ? Reason::DnsUnanswered : call.unavailable);
        return call.finish(Outcome::Passed, Reason::None, Evidence::BoundEgress);
    } catch (...) { return {}; }
}

WindowsDiagnosticNativeVerdict WindowsDiagnosticNativeOperations::requestHttps204(const WindowsDiagnosticBoundNetwork& network, const WindowsDiagnosticApprovedEndpoint& endpoint,
    const WindowsDiagnosticResolvedAddresses& resolved, const WindowsDiagnosticBudget& budget) noexcept {
    try {
        const auto owner=implementation_; if (!owner->platform || !owner->clock || !capabilities().boundHttps204) return {};
        Implementation::Call call(*owner,budget); if (!call.admit(network,endpoint)) return call.finish(Outcome::Skipped,Reason::BindingUnproven);
        if (resolved.verdict.outcome != Outcome::Passed || resolved.verdict.evidence != Evidence::BoundDns || resolved.endpointEpoch != endpoint.policyEpoch || resolved.bindingEpoch != network.bindingEpoch ||
            resolved.addresses.empty() || resolved.addresses.size()>8 || !recent(call.started,resolved.observedAt)) return call.finish(Outcome::Skipped,Reason::PrerequisiteUnavailable);
        for (const auto& text : resolved.addresses) { const auto ip=parseIp(text); if (!ip || !usable(*ip)) return call.finish(Outcome::Skipped,Reason::PrerequisiteUnavailable); }
        Reason failure=Reason::BindingUnproven;
        for (const auto& target : resolved.addresses) for (const auto& source : network.preferredLocalAddresses) {
            if (!call.allowed()) return call.finish(Outcome::Failed,failure);
            if (parseIp(source)->ipv6 != parseIp(target)->ipv6) continue;
            auto socket=owner->connect(call,network,source,target,false); if (!socket) continue;
            auto tls=owner->platform->openTls(endpoint.asciiHost); failure=Reason::TlsUnconfirmed;
            if (!tls || !call.allowed()) continue;
            std::vector<std::uint8_t> pending, token; pending.reserve(BufferLimit); token.reserve(BufferLimit);
            bool established=false;
            for (unsigned leg=0;leg<64 && call.allowed();++leg) {
                const auto step=tls->handshake(pending,token);
                if (!call.allowed() || step.consumed>pending.size() || token.size()>BufferLimit) break;
                if (!token.empty() && !owner->sendAll(call,*socket,token)) break;
                pending.erase(pending.begin(),pending.begin()+step.consumed);
                if (step.status==Tls::Complete) { established=true; break; }
                if (step.status!=Tls::Continue && step.status!=Tls::NeedInput) break;
                std::array<std::uint8_t,BufferLimit> scratch{};
                const auto input=owner->receive(call,*socket,std::span<std::uint8_t>(scratch).first(BufferLimit-pending.size()));
                if (input.status!=Io::Complete || !input.bytes || pending.size()+input.bytes>BufferLimit) break;
                pending.insert(pending.end(),scratch.begin(),scratch.begin()+input.bytes);
            }
            if (!established || !call.allowed() || !tls->validatePeer(endpoint) || !call.allowed() || !socket->boundInterfaceIs(network.interfaceIndex) || !socket->localAddressIs(source) ||
                !socket->peerIs(target,443) || !owner->platform->routeMatches(network.interfaceLuid,network.interfaceIndex,source,target) || !call.allowed()) continue;
            const auto request="GET "+endpoint.originFormPath+" HTTP/1.1\r\nHost: "+endpoint.asciiHost+"\r\nUser-Agent: Devour-Diagnostics/1\r\nConnection: close\r\nCache-Control: no-store\r\nPragma: no-cache\r\n\r\n";
            if (!tls->encrypt(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(request.data()),request.size()),token) || token.empty() || token.size()>BufferLimit || !call.allowed() ||
                !owner->sendAll(call,*socket,token)) continue;
            std::string headers; headers.reserve(HeaderLimit); bool complete=false; failure=Reason::Non204;
            for (unsigned record=0;record<128 && call.allowed();++record) {
                if (!pending.empty()) {
                    std::vector<std::uint8_t> plaintext; const auto step=tls->decrypt(pending,plaintext);
                    if (!call.allowed() || step.consumed>pending.size() || plaintext.size()>HeaderLimit-headers.size()) break;
                    if (step.status==Tls::Complete) {
                        if (!step.consumed) break;
                        headers.append(reinterpret_cast<const char*>(plaintext.data()),plaintext.size());
                        pending.erase(pending.begin(),pending.begin()+step.consumed);
                        const auto end=headers.find("\r\n\r\n");
                        if (end!=std::string::npos) { complete=end+4==headers.size() && pending.empty() && headers204(headers,endpoint,failure); break; }
                        if (!plaintext.empty()) SecureZeroMemory(plaintext.data(),plaintext.size());
                    } else if (step.status!=Tls::NeedInput) { failure=Reason::TlsUnconfirmed; break; }
                }
                if (pending.size()==BufferLimit) break;
                std::array<std::uint8_t,BufferLimit> scratch{};
                const auto input=owner->receive(call,*socket,std::span<std::uint8_t>(scratch).first(BufferLimit-pending.size()));
                if (input.status!=Io::Complete || !input.bytes || pending.size()+input.bytes>BufferLimit) break;
                pending.insert(pending.end(),scratch.begin(),scratch.begin()+input.bytes);
            }
            if (!headers.empty()) SecureZeroMemory(headers.data(),headers.size());
            if (!pending.empty()) SecureZeroMemory(pending.data(),pending.size());
            if (!token.empty()) SecureZeroMemory(token.data(),token.size());
            if (complete && call.allowed() && socket->boundInterfaceIs(network.interfaceIndex) && socket->localAddressIs(source) && socket->peerIs(target,443) &&
                owner->platform->routeMatches(network.interfaceLuid,network.interfaceIndex,source,target) && call.allowed()) { socket->close(); return call.finish(Outcome::Passed,Reason::None,Evidence::BoundHttps204); }
        }
        return call.finish(failure==Reason::BindingUnproven ? Outcome::Skipped : Outcome::Failed,
            failure==Reason::BindingUnproven ? call.unavailable : failure);
    } catch (...) { return {}; }
}

void WindowsDiagnosticNativeOperations::requestStop() noexcept {
    if (const auto state=implementation_->active.load()) { state->drain.store(WindowsDiagnosticNativeDrainState::Quarantined); state->stop.request_stop(); }
}
WindowsDiagnosticNativeDrainState WindowsDiagnosticNativeOperations::drainState() const noexcept {
    if (const auto state=implementation_->active.load()) return state->drain.load();
    return WindowsDiagnosticNativeDrainState::Quiescent;
}

} // namespace devour::agent

#endif
