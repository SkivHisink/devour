#include "agent/windows/WindowsTrafficJournalEtw.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

using namespace devour::agent;
using namespace std::chrono_literals;

constexpr GUID NetworkProvider{0x7dd42a49, 0x5329, 0x4832, {0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}};
constexpr GUID DnsProvider{0x1c95126e, 0x7eea, 0x49a9, {0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d}};
constexpr std::int64_t EventTime = 1731650000123LL;
constexpr std::int64_t FileTime = 116444736000000000LL + EventTime * 10000LL;

void expect(const bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

EVENT_RECORD fixture(const GUID& provider, const USHORT eventId, std::vector<std::uint8_t>& payload)
{
    EVENT_RECORD record{};
    record.EventHeader.ProviderId = provider;
    record.EventHeader.EventDescriptor.Id = eventId;
    record.EventHeader.ProcessId = 990U;
    record.EventHeader.TimeStamp.QuadPart = FileTime;
    record.UserData = payload.data();
    record.UserDataLength = static_cast<USHORT>(payload.size());
    return record;
}

void verifyFlow(const USHORT eventId, const bool ipv6, const bool udp)
{
    const std::array<std::uint8_t, 16U> remoteV6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 11};
    const std::array<std::uint8_t, 16U> localV6{0xfd, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 22};
    const std::array<std::uint8_t, 16U> remoteV4{203, 0, 113, 11};
    const std::array<std::uint8_t, 16U> localV4{10, 0, 0, 22};
    const auto& remote = ipv6 ? remoteV6 : remoteV4;
    const auto& local = ipv6 ? localV6 : localV4;
    const auto addressSize = ipv6 ? 16U : 4U;
    const auto portsOffset = 8U + addressSize * 2U;
    std::vector<std::uint8_t> bytes(portsOffset + (udp ? 12U : 28U));
    const std::uint32_t payloadPid = 1234U;
    std::memcpy(bytes.data(), &payloadPid, sizeof(payloadPid));
    std::copy_n(remote.begin(), addressSize, bytes.begin() + 8U);
    std::copy_n(local.begin(), addressSize, bytes.begin() + 8U + addressSize);
    bytes[portsOffset] = 0x01;
    bytes[portsOffset + 1U] = 0xbb;
    bytes[portsOffset + 2U] = 0xc0;
    bytes[portsOffset + 3U] = 0x01;

    auto record = fixture(NetworkProvider, eventId, bytes);
    WindowsTrafficJournalRawEvent queued;
    expect(copyWindowsTrafficJournalEtwEvent(record, queued) == WindowsTrafficJournalEtwCopy::Copied,
        "manifest flow was not admitted");
    const auto rawCopy = queued;
    std::ranges::fill(bytes, std::uint8_t{0U}); // ETW owns and reuses the original buffer.
    const auto event = decodeWindowsTrafficJournalEtw(rawCopy);
    const auto* flow = event ? std::get_if<WindowsTrafficJournalFlow>(&*event) : nullptr;
    const auto family = ipv6 ? WireGuardAddressFamily::Ipv6 : WireGuardAddressFamily::Ipv4;
    expect(flow && flow->source == WireGuardIpAddress{family, local} &&
        flow->destination == WireGuardIpAddress{family, remote} && flow->sourcePort == 49153U &&
        flow->destinationPort == 443U && flow->pid == payloadPid && flow->unixMilliseconds == EventTime && flow->udp == udp,
        "manifest flow misdecoded address order, ports, PID, timestamp or protocol");

    --queued.size;
    expect(!decodeWindowsTrafficJournalEtw(queued), "truncated flow decoded");
    ++record.EventHeader.EventDescriptor.Version;
    expect(copyWindowsTrafficJournalEtwEvent(record, queued) == WindowsTrafficJournalEtwCopy::Ignored,
        "unknown schema version admitted");
}

void appendString(std::vector<std::uint8_t>& bytes, const std::wstring& value)
{
    const auto* start = reinterpret_cast<const std::uint8_t*>(value.c_str());
    bytes.insert(bytes.end(), start, start + (value.size() + 1U) * sizeof(wchar_t));
}

void verifyDns()
{
    std::vector<std::uint8_t> payload;
    appendString(payload, L"www.example.test");
    const auto numberOffset = payload.size();
    payload.resize(numberOffset + 16U);
    payload[numberOffset] = 248U; // DNS_TYPE_ADDRS, QueryType in the manifest's little-endian uint32.
    const std::wstring answers = L"type: 5 alias.example.test;type: 5 cdn.example.test;203.0.113.7;2001:db8::7;";
    appendString(payload, answers);

    auto record = fixture(DnsProvider, 3008U, payload);
    WindowsTrafficJournalRawEvent raw;
    expect(copyWindowsTrafficJournalEtwEvent(record, raw) == WindowsTrafficJournalEtwCopy::Copied,
        "completion was not admitted");
    const auto event = decodeWindowsTrafficJournalEtw(raw);
    const auto* dns = event ? std::get_if<WindowsTrafficJournalDns>(&*event) : nullptr;
    expect(dns && dns->queryName == "www.example.test" &&
        dns->results == "type: 5 alias.example.test;type: 5 cdn.example.test;203.0.113.7;2001:db8::7;" &&
        dns->pid == record.EventHeader.ProcessId && dns->unixMilliseconds == EventTime,
        "DNS completion fields or answers were not recovered");
    for (const auto type : {1U, 5U, 28U}) {
        raw.payload[numberOffset] = static_cast<std::uint8_t>(type);
        expect(decodeWindowsTrafficJournalEtw(raw).has_value(), "address-related DNS query type rejected");
    }
    raw.payload[numberOffset] = 16U; // TXT data may resemble an IP address.
    expect(!decodeWindowsTrafficJournalEtw(raw), "unrelated DNS answer type admitted");
    raw.payload[numberOffset] = 248U;
    raw.payload[numberOffset + 12U] = 1U;
    expect(!decodeWindowsTrafficJournalEtw(raw), "failed DNS result admitted");
    raw.payload[numberOffset + 12U] = 0U;
    --raw.size;
    expect(!decodeWindowsTrafficJournalEtw(raw), "unterminated DNS result admitted");
    record.UserDataLength = static_cast<USHORT>(raw.payload.size() + 1U);
    expect(copyWindowsTrafficJournalEtwEvent(record, raw) == WindowsTrafficJournalEtwCopy::Dropped,
        "oversized DNS result not flagged for drop accounting");
    record.EventHeader.ProviderId = NetworkProvider;
    expect(copyWindowsTrafficJournalEtwEvent(record, raw) == WindowsTrafficJournalEtwCopy::Ignored,
        "same event number from an unrelated provider admitted");
}

void requireWin32(const std::uint32_t status, const char* operation)
{
    if (status) throw std::runtime_error(std::string(operation) + " returned " + std::to_string(status));
}

struct Socket {
    SOCKET value{INVALID_SOCKET};
    ~Socket() { if (value != INVALID_SOCKET) closesocket(value); }
};

struct Winsock {
    Winsock()
    {
        WSADATA data;
        requireWin32(static_cast<std::uint32_t>(WSAStartup(MAKEWORD(2, 2), &data)), "WSAStartup");
    }
    ~Winsock() { WSACleanup(); }
};

void emitLoopbackTraffic(const bool ipv6, const bool udp)
{
    const auto family = ipv6 ? AF_INET6 : AF_INET;
    const auto kind = udp ? SOCK_DGRAM : SOCK_STREAM;
    const Socket listener{socket(family, kind, 0)};
    const Socket client{socket(family, kind, 0)};
    expect(listener.value != INVALID_SOCKET && client.value != INVALID_SOCKET, "loopback socket creation failed");
    sockaddr_in v4{};
    v4.sin_family = AF_INET;
    v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sockaddr_in6 v6{};
    v6.sin6_family = AF_INET6;
    v6.sin6_addr.u.Byte[15] = 1U;
    auto* address = ipv6 ? reinterpret_cast<sockaddr*>(&v6) : reinterpret_cast<sockaddr*>(&v4);
    int size = ipv6 ? sizeof(v6) : sizeof(v4);
    expect(bind(listener.value, address, size) == 0 && getsockname(listener.value, address, &size) == 0,
        "loopback bind failed");
    if (udp) expect(sendto(client.value, "X", 1, 0, address, size) == 1, "loopback UDP send failed");
    else expect(listen(listener.value, 1) == 0 && connect(client.value, address, size) == 0, "loopback TCP connect failed");
}

bool sessionActive()
{
    struct TraceQuery {
        EVENT_TRACE_PROPERTIES properties{};
        std::array<wchar_t, 1025U> name{};
    } query;
    query.properties.Wnode.BufferSize = sizeof(query);
    query.properties.LoggerNameOffset = offsetof(TraceQuery, name);
    const auto status = ControlTraceW(0U, L"Devour.VpnAgent.TrafficJournal", &query.properties, EVENT_TRACE_CONTROL_QUERY);
    if (status == ERROR_WMI_INSTANCE_NOT_FOUND) return false;
    requireWin32(status, "ETW session query");
    return true;
}

bool waitForSession(const bool running)
{
    const auto deadline = std::chrono::steady_clock::now() + 12s;
    do {
        if (sessionActive() == running) return true;
        std::this_thread::sleep_for(20ms);
    } while (std::chrono::steady_clock::now() < deadline);
    return false;
}

void verifyLiveCrashCleanup()
{
    std::wstring image(32768U, L'\0');
    const auto length = GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size()));
    expect(length && length < image.size(), "live test image lookup failed");
    image.resize(length);
    auto command = L"\"" + image + L"\" --live-crash-owner";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    expect(CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
        nullptr, nullptr, &startup, &child) != FALSE, "live crash fixture launch failed");
    CloseHandle(child.hThread);
    const std::unique_ptr<void, decltype(&CloseHandle)> process(child.hProcess, CloseHandle);
    bool ready = false;
    try {
        ready = waitForSession(true);
    } catch (...) {
        TerminateProcess(process.get(), 1U);
        throw;
    }
    expect(TerminateProcess(process.get(), 1U) != FALSE && WaitForSingleObject(process.get(), 3000U) == WAIT_OBJECT_0,
        "live crash fixture did not exit");
    expect(ready && waitForSession(false), "crashed controller left its ETW session active");
}

int liveTests()
{
    const Winsock winsock;
    std::atomic<unsigned> observed{0U};
    const auto etw = makeWindowsTrafficJournalEtw();
    requireWin32(etw->cleanupStale(), "stale ETW cleanup");
    expect(!sessionActive(), "stale ETW logger remains active");
    requireWin32(etw->start([](void* context, const WindowsTrafficJournalRawEvent& raw) noexcept {
        // The smoke test checks fixed flow payloads and skips allocating DNS decoding.
        if (raw.kind == WindowsTrafficJournalEtwKind::Dns) return;
        const auto event = decodeWindowsTrafficJournalEtw(raw);
        const auto* flow = event ? std::get_if<WindowsTrafficJournalFlow>(&*event) : nullptr;
        if (!flow || flow->pid != GetCurrentProcessId()) return;
        static_cast<std::atomic<unsigned>*>(context)->fetch_or(1U << static_cast<unsigned>(raw.kind));
    }, &observed), "ETW start");
    emitLoopbackTraffic(false, false);
    emitLoopbackTraffic(true, false);
    emitLoopbackTraffic(false, true);
    emitLoopbackTraffic(true, true);
    const auto deadline = std::chrono::steady_clock::now() + 12s;
    while (observed.load() != 0x0fU && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(20ms);
    etw->stop();
    expect(observed.load() == 0x0fU, "live ETW did not decode and attribute all four loopback flow types");
    expect(!sessionActive(), "ETW stop left the logger active");
    verifyLiveCrashCleanup();
    requireWin32(etw->cleanupStale(), "post-crash ETW cleanup");
    return 0;
}

bool liveRequested()
{
    wchar_t flag[2]{};
    return GetEnvironmentVariableW(L"DEVOUR_RUN_LIVE_TRAFFIC_JOURNAL_ETW", flag, 2U) == 1U && flag[0] == L'1';
}

} // namespace

int wmain(const int argc, wchar_t** argv)
{
    const std::wstring_view argument = argc >= 2 ? argv[1] : L"";
    if (argument == WindowsTrafficJournalCrashGuardArgument)
        return runWindowsTrafficJournalCrashGuard(argc, argv);
    try {
        if (argument == L"--live") return liveRequested() ? liveTests() : 77;
        if (argument == L"--live-crash-owner") {
            if (!liveRequested()) return 77;
            const auto etw = makeWindowsTrafficJournalEtw();
            requireWin32(etw->start([](void*, const WindowsTrafficJournalRawEvent&) noexcept {}, nullptr), "crash fixture ETW start");
            std::this_thread::sleep_for(60s);
            return 0;
        }
        verifyFlow(12U, false, false);
        verifyFlow(28U, true, false);
        verifyFlow(42U, false, true);
        verifyFlow(58U, true, true);
        verifyDns();
        expect(runWindowsTrafficJournalCrashGuard(1, nullptr) == ERROR_INVALID_PARAMETER, "malformed guard launch admitted");
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
