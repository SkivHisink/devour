#include "agent/windows/WindowsTrafficJournalEtw.h"

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <sddl.h>
#include <windns.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <limits>
#include <span>
#include <thread>
#include <vector>

namespace devour::agent {
namespace {

constexpr GUID KernelNetworkProvider{0x7dd42a49, 0x5329, 0x4832, {0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}};
constexpr GUID DnsClientProvider{0x1c95126e, 0x7eea, 0x49a9, {0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d}};
constexpr GUID EtwLostProvider{0x6a399ae0, 0x4bc6, 0x4de9, {0x87, 0x0b, 0x36, 0x57, 0xf8, 0x94, 0x7e, 0x7e}};
constexpr USHORT TcpV4Connect = 12U;
constexpr USHORT TcpV6Connect = 28U;
constexpr USHORT UdpV4Send = 42U;
constexpr USHORT UdpV6Send = 58U;
constexpr USHORT DnsQueryCompleted = 3008U;
constexpr std::int64_t UnixEpochFileTime = 116444736000000000LL;

constexpr wchar_t SessionName[] = L"Devour.VpnAgent.TrafficJournal";
constexpr wchar_t GuardMutexName[] = L"Global\\Devour.VpnAgent.TrafficJournal.StopOwner";
constexpr DWORD GuardMutexTimeout = 3000U;
constexpr DWORD GuardProcessTimeout = 7000U;

std::optional<WindowsTrafficJournalEtwKind> eventKind(const EVENT_HEADER& header) noexcept
{
    // Provider ID, event ID and version identify the manifest payload layout.
    if (header.EventDescriptor.Version != 0U) return std::nullopt;
    if (IsEqualGUID(header.ProviderId, KernelNetworkProvider)) {
        switch (header.EventDescriptor.Id) {
        case TcpV4Connect: return WindowsTrafficJournalEtwKind::TcpV4;
        case TcpV6Connect: return WindowsTrafficJournalEtwKind::TcpV6;
        case UdpV4Send: return WindowsTrafficJournalEtwKind::UdpV4;
        case UdpV6Send: return WindowsTrafficJournalEtwKind::UdpV6;
        default: return std::nullopt;
        }
    }
    if (IsEqualGUID(header.ProviderId, DnsClientProvider) && header.EventDescriptor.Id == DnsQueryCompleted)
        return WindowsTrafficJournalEtwKind::Dns;
    return std::nullopt;
}

template<typename Value>
Value readScalar(const std::span<const std::uint8_t> bytes, const std::size_t offset) noexcept
{
    Value value{};
    std::memcpy(&value, bytes.data() + offset, sizeof(value));
    return value;
}

std::uint16_t readNetworkPort(const std::span<const std::uint8_t> bytes, const std::size_t offset) noexcept
{
    return static_cast<std::uint16_t>((bytes[offset] << 8U) | bytes[offset + 1U]);
}

std::optional<std::wstring> readUtf16String(
    const std::span<const std::uint8_t> bytes, std::size_t& cursor)
{
    std::wstring value;
    while (bytes.size() - cursor >= sizeof(wchar_t)) {
        const auto unit = readScalar<wchar_t>(bytes, cursor);
        cursor += sizeof(wchar_t);
        if (unit == L'\0') return value;
        value.push_back(unit);
    }
    return std::nullopt;
}

std::string utf8(const std::wstring& value)
{
    if (value.empty()) return {};
    const auto length = static_cast<int>(value.size());
    const auto bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), length, nullptr, 0, nullptr, nullptr);
    if (bytes == 0) return {};
    std::string result(static_cast<std::size_t>(bytes), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), length, result.data(), bytes, nullptr, nullptr) != bytes)
        return {};
    return result;
}

std::optional<WindowsTrafficJournalEvent> decodeDns(
    const WindowsTrafficJournalRawEvent& raw, const std::span<const std::uint8_t> bytes)
{
    // DNS-Client/3008: QueryName, QueryType, QueryOptions, QueryStatus, QueryResults.
    std::size_t cursor = 0U;
    const auto query = readUtf16String(bytes, cursor);
    constexpr std::size_t StatusOffset = sizeof(std::uint32_t) + sizeof(std::uint64_t);
    constexpr std::size_t NumberBytes = StatusOffset + sizeof(std::uint32_t);
    if (!query || query->empty() || bytes.size() - cursor < NumberBytes) return std::nullopt;
    const auto type = readScalar<std::uint32_t>(bytes, cursor);
    if (type != DNS_TYPE_A && type != DNS_TYPE_AAAA && type != DNS_TYPE_CNAME && type != DNS_TYPE_ADDRS)
        return std::nullopt;
    if (readScalar<std::uint32_t>(bytes, cursor + StatusOffset) != ERROR_SUCCESS) return std::nullopt;
    cursor += NumberBytes;
    const auto answers = readUtf16String(bytes, cursor);
    if (!answers || cursor != bytes.size()) return std::nullopt;
    auto queryName = utf8(*query);
    auto results = utf8(*answers);
    if (queryName.empty() || results.empty()) return std::nullopt;
    return WindowsTrafficJournalDns{
        std::move(queryName), std::move(results), raw.pid, raw.unixMilliseconds};
}

struct TraceProperties {
    EVENT_TRACE_PROPERTIES properties{};
    wchar_t loggerName[std::size(SessionName)]{};

    TraceProperties() noexcept
    {
        properties.Wnode.BufferSize = sizeof(*this);
        properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        properties.LoggerNameOffset = offsetof(TraceProperties, loggerName);
        // No ETL filename, file mode, or AutoLogger configuration.
    }
};

DWORD stopTrace(const TRACEHANDLE session = 0U) noexcept
{
    TraceProperties properties;
    const auto status = ControlTraceW(session, session ? nullptr : SessionName, &properties.properties, EVENT_TRACE_CONTROL_STOP);
    // ETW documents MORE_DATA as a completed stop with insufficient output space.
    if (status == ERROR_WMI_INSTANCE_NOT_FOUND || status == ERROR_MORE_DATA || status == ERROR_ACTIVE_CONNECTIONS)
        return ERROR_SUCCESS;
    return status;
}

template<std::size_t Count>
DWORD enableProvider(
    const TRACEHANDLE session, const GUID& provider, const ULONGLONG keywords,
    const std::array<USHORT, Count>& eventIds) noexcept
{
    struct Filter {
        BOOLEAN filterIn{TRUE};
        UCHAR reserved{0U};
        USHORT count{static_cast<USHORT>(Count)};
        std::array<USHORT, Count> events;
    } filter{.events = eventIds};
    static_assert(offsetof(Filter, events) == offsetof(EVENT_FILTER_EVENT_ID, Events));
    EVENT_FILTER_DESCRIPTOR descriptor{
        .Ptr = reinterpret_cast<ULONGLONG>(&filter),
        .Size = static_cast<ULONG>(sizeof(filter)),
        .Type = EVENT_FILTER_TYPE_EVENT_ID,
    };
    ENABLE_TRACE_PARAMETERS parameters{};
    parameters.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    parameters.EnableFilterDesc = &descriptor;
    parameters.FilterDescCount = 1U;
    return EnableTraceEx2(session, &provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        TRACE_LEVEL_INFORMATION, keywords, 0U, 1000U, &parameters);
}

struct CloseNativeHandle {
    void operator()(void* handle) const noexcept { CloseHandle(handle); }
};
using NativeHandle = std::unique_ptr<void, CloseNativeHandle>;

DWORD openGuardMutex(NativeHandle& mutex) noexcept
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr)) return GetLastError();
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    mutex.reset(CreateMutexExW(&security, GuardMutexName, 0U, SYNCHRONIZE | MUTEX_MODIFY_STATE));
    const auto error = mutex ? ERROR_SUCCESS : GetLastError();
    LocalFree(descriptor);
    return error;
}

DWORD acquireGuardMutex(HANDLE mutex) noexcept
{
    const auto wait = WaitForSingleObject(mutex, GuardMutexTimeout);
    if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED) return ERROR_SUCCESS;
    return wait == WAIT_FAILED ? GetLastError() : ERROR_BUSY;
}

HANDLE parseInheritedHandle(const std::wstring_view value) noexcept
{
    std::uintptr_t result = 0U;
    for (const wchar_t character : value) {
        if (character < L'0' || character > L'9') return nullptr;
        const auto digit = static_cast<std::uintptr_t>(character - L'0');
        if (result > ((std::numeric_limits<std::uintptr_t>::max)() - digit) / 10U) return nullptr;
        result = result * 10U + digit;
    }
    return reinterpret_cast<HANDLE>(result);
}

bool sameExecutableAsParent(HANDLE parent) noexcept
{
    const auto parentPid = GetProcessId(parent);
    if (parentPid == 0U || parentPid == GetCurrentProcessId()) return false;
    std::array<wchar_t, 32768U> ownImage;
    std::array<wchar_t, 32768U> parentImage;
    auto ownLength = static_cast<DWORD>(ownImage.size());
    auto parentLength = static_cast<DWORD>(parentImage.size());
    if (!QueryFullProcessImageNameW(GetCurrentProcess(), 0U, ownImage.data(), &ownLength) ||
        !QueryFullProcessImageNameW(parent, 0U, parentImage.data(), &parentLength)) return false;
    return CompareStringOrdinal(ownImage.data(), static_cast<int>(ownLength), parentImage.data(),
        static_cast<int>(parentLength), TRUE) == CSTR_EQUAL;
}

struct DeleteProcessAttributes {
    void operator()(LPPROC_THREAD_ATTRIBUTE_LIST list) const noexcept { DeleteProcThreadAttributeList(list); }
};

DWORD launchCrashGuard(NativeHandle& process, NativeHandle& stopEvent)
{
    std::wstring executable(32768U, L'\0');
    const auto length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
    if (!length) return GetLastError();
    if (length == executable.size()) return ERROR_INSUFFICIENT_BUFFER;
    executable.resize(length);

    HANDLE parent = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &parent,
            SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, TRUE, 0U)) return GetLastError();
    const NativeHandle parentHandle(parent);
    SECURITY_ATTRIBUTES inheritable{sizeof(inheritable), nullptr, TRUE};
    const NativeHandle stop(CreateEventW(&inheritable, TRUE, FALSE, nullptr));
    if (!stop) return GetLastError();
    const NativeHandle ready(CreateEventW(&inheritable, TRUE, FALSE, nullptr));
    if (!ready) return GetLastError();

    SIZE_T bytes = 0U;
    InitializeProcThreadAttributeList(nullptr, 1U, 0U, &bytes);
    if (!bytes) return GetLastError();
    std::vector<std::byte> storage(bytes);
    const auto attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(attributes, 1U, 0U, &bytes)) return GetLastError();
    const std::unique_ptr<_PROC_THREAD_ATTRIBUTE_LIST, DeleteProcessAttributes> attributeOwner(attributes);
    std::array handles{parent, stop.get(), ready.get()};
    if (!UpdateProcThreadAttribute(attributes, 0U, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles.data(), sizeof(handles), nullptr, nullptr)) return GetLastError();

    std::wstring command = L"\"" + executable + L"\" " + std::wstring(WindowsTrafficJournalCrashGuardArgument);
    for (const auto handle : handles) {
        command += L' ';
        command += std::to_wstring(reinterpret_cast<std::uintptr_t>(handle));
    }
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = attributes;
    PROCESS_INFORMATION child{};
    BOOL inJob = FALSE;
    if (!IsProcessInJob(GetCurrentProcess(), nullptr, &inJob)) return GetLastError();
    const auto flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | (inJob ? CREATE_BREAKAWAY_FROM_JOB : 0U);
    if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE, flags,
            nullptr, nullptr, &startup.StartupInfo, &child)) return GetLastError();
    CloseHandle(child.hThread);
    process.reset(child.hProcess);
    // We retain a local non-inheritable stop handle after CreateProcess returns.
    if (!DuplicateHandle(GetCurrentProcess(), stop.get(), GetCurrentProcess(), &parent,
            EVENT_MODIFY_STATE, FALSE, 0U)) {
        const auto error = GetLastError();
        SetEvent(stop.get());
        return error;
    }
    stopEvent.reset(parent);
    // A job that kills descendants when its owner exits cannot provide a
    // process-death guard. Confirm breakaway before starting the logger.
    BOOL childInJob = FALSE;
    if (!IsProcessInJob(process.get(), nullptr, &childInJob)) return GetLastError();
    if (childInJob) return ERROR_ACCESS_DENIED;
    const HANDLE waiting[]{process.get(), ready.get()};
    const auto wait = WaitForMultipleObjects(static_cast<DWORD>(std::size(waiting)), waiting, FALSE, GuardProcessTimeout);
    if (wait == WAIT_OBJECT_0 + 1U) return ERROR_SUCCESS;
    if (wait == WAIT_OBJECT_0) {
        DWORD exitCode = ERROR_PROCESS_ABORTED;
        if (GetExitCodeProcess(process.get(), &exitCode) && exitCode != ERROR_SUCCESS) return exitCode;
        return ERROR_PROCESS_ABORTED;
    }
    return wait == WAIT_FAILED ? GetLastError() : ERROR_TIMEOUT;
}

class WindowsTrafficJournalEtw final : public IWindowsTrafficJournalEtw {
public:
    ~WindowsTrafficJournalEtw() override { stop(); }

    std::uint32_t cleanupStale() noexcept override
    {
        NativeHandle mutex;
        auto error = openGuardMutex(mutex);
        if (!error) error = acquireGuardMutex(mutex.get());
        if (error) return error;
        error = stopTrace();
        ReleaseMutex(mutex.get());
        return error;
    }

    std::uint32_t start(const WindowsTrafficJournalEtwSink sink, void* const context) noexcept override
    {
        if (!sink) return ERROR_INVALID_PARAMETER;
        if (session_ || guardProcess_) return ERROR_ALREADY_EXISTS;
        failure_.store(ERROR_SUCCESS, std::memory_order_relaxed);
        dropped_.store(0U, std::memory_order_relaxed);
        try {
            const auto status = startSession(sink, context);
            if (status != ERROR_SUCCESS) stop();
            return status;
        } catch (...) {
            stop();
            return ERROR_NOT_ENOUGH_MEMORY;
        }
    }

    void stop() noexcept override
    {
        stopping_.store(true, std::memory_order_release);
        const auto traceError = session_ ? stopTrace(session_) : ERROR_SUCCESS;
        session_ = 0U;
        if (consumer_ != INVALID_PROCESSTRACE_HANDLE) CloseTrace(consumer_);
        consumer_ = INVALID_PROCESSTRACE_HANDLE;
        if (thread_.joinable()) thread_.join();
        if (guardStop_) SetEvent(guardStop_.get());
        if (guardProcess_) {
            DWORD status = ERROR_TIMEOUT;
            if (WaitForSingleObject(guardProcess_.get(), GuardProcessTimeout) == WAIT_OBJECT_0)
                GetExitCodeProcess(guardProcess_.get(), &status);
            if (traceError && status) failure_.store(traceError, std::memory_order_relaxed);
        }
        guardStop_.reset();
        guardProcess_.reset();
        sink_ = nullptr;
        sinkContext_ = nullptr;
    }

    std::uint32_t failure() const noexcept override
    {
        const auto error = failure_.load(std::memory_order_acquire);
        if (error) return error;
        if (guardProcess_ && WaitForSingleObject(guardProcess_.get(), 0U) == WAIT_OBJECT_0)
            return ERROR_PROCESS_ABORTED;
        return ERROR_SUCCESS;
    }

    std::uint64_t dropped() const noexcept override { return dropped_.load(std::memory_order_relaxed); }

private:
    DWORD startSession(const WindowsTrafficJournalEtwSink sink, void* const context)
    {
        const auto guardError = launchCrashGuard(guardProcess_, guardStop_);
        if (guardError) return guardError;

        TraceProperties trace;
        trace.properties.Wnode.ClientContext = 1U; // QPC, translated by ProcessTrace to FILETIME.
        trace.properties.BufferSize = 16U; // KiB
        trace.properties.MinimumBuffers = 16U;
        trace.properties.MaximumBuffers = 128U;
        trace.properties.FlushTimer = 1U;
        trace.properties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_INDEPENDENT_SESSION_MODE |
            EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN;
        auto status = StartTraceW(&session_, SessionName, &trace.properties);
        if (status) {
            session_ = 0U;
            return status;
        }
        EVENT_TRACE_LOGFILEW logfile{};
        logfile.LoggerName = const_cast<wchar_t*>(SessionName);
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.EventRecordCallback = onRecord;
        logfile.Context = this;
        consumer_ = OpenTraceW(&logfile);
        if (consumer_ == INVALID_PROCESSTRACE_HANDLE) return GetLastError();
        sink_ = sink;
        sinkContext_ = context;
        stopping_.store(false, std::memory_order_release);
        thread_ = std::thread([this, consumer = consumer_]() mutable {
            // Bulk optional work stays at the priority of ordinary programs.
            (void)SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST);
            const auto result = ProcessTrace(&consumer, 1U, nullptr, nullptr);
            if (!stopping_.load(std::memory_order_acquire)) {
                failure_.store(result != ERROR_SUCCESS ? result : ERROR_CONNECTION_ABORTED, std::memory_order_release);
                // Stop the logger even if nobody is polling the journal when
                // its consumer fails. stop() joins before closing this handle.
                SetEvent(guardStop_.get());
            }
        });
        status = enableProvider(session_, KernelNetworkProvider, 0x30U,
            std::array{TcpV4Connect, TcpV6Connect, UdpV4Send, UdpV6Send});
        if (status) return status;
        status = enableProvider(session_, DnsClientProvider, 0U, std::array{DnsQueryCompleted});
        if (status) return status;
        return failure();
    }

    static void WINAPI onRecord(EVENT_RECORD* const record) noexcept
    {
        auto& observer = *static_cast<WindowsTrafficJournalEtw*>(record->UserContext);
        if (observer.stopping_.load(std::memory_order_acquire)) return;
        // RT_LostEvent OPCODE 32/33/34 reports a loss without an event count.
        const auto opcode = record->EventHeader.EventDescriptor.Opcode;
        if (opcode >= 32U && opcode <= 34U && IsEqualGUID(record->EventHeader.ProviderId, EtwLostProvider)) {
            observer.dropped_.fetch_add(1U, std::memory_order_relaxed);
            return;
        }
        WindowsTrafficJournalRawEvent raw;
        const auto copied = copyWindowsTrafficJournalEtwEvent(*record, raw);
        if (copied == WindowsTrafficJournalEtwCopy::Copied) observer.sink_(observer.sinkContext_, raw);
        if (copied == WindowsTrafficJournalEtwCopy::Dropped) observer.dropped_.fetch_add(1U, std::memory_order_relaxed);
    }

    TRACEHANDLE session_{0U};
    TRACEHANDLE consumer_{INVALID_PROCESSTRACE_HANDLE};
    NativeHandle guardProcess_;
    NativeHandle guardStop_;
    std::thread thread_;
    WindowsTrafficJournalEtwSink sink_{nullptr};
    void* sinkContext_{nullptr};
    std::atomic<bool> stopping_{true};
    std::atomic<std::uint32_t> failure_{ERROR_SUCCESS};
    std::atomic<std::uint64_t> dropped_{0U};
};

} // namespace

WindowsTrafficJournalEtwCopy copyWindowsTrafficJournalEtwEvent(
    const EVENT_RECORD& record, WindowsTrafficJournalRawEvent& raw) noexcept
{
    const auto kind = eventKind(record.EventHeader);
    if (!kind) return WindowsTrafficJournalEtwCopy::Ignored;
    if (!record.UserData || record.UserDataLength == 0U || record.UserDataLength > raw.payload.size() ||
        record.EventHeader.TimeStamp.QuadPart <= UnixEpochFileTime) return WindowsTrafficJournalEtwCopy::Dropped;
    raw.kind = *kind;
    raw.pid = record.EventHeader.ProcessId;
    raw.unixMilliseconds = (record.EventHeader.TimeStamp.QuadPart - UnixEpochFileTime) / 10000U;
    raw.size = record.UserDataLength;
    std::memcpy(raw.payload.data(), record.UserData, raw.size);
    return WindowsTrafficJournalEtwCopy::Copied;
}

std::optional<WindowsTrafficJournalEvent> decodeWindowsTrafficJournalEtw(const WindowsTrafficJournalRawEvent& raw)
{
    if (raw.unixMilliseconds <= 0 || raw.size > raw.payload.size()) return std::nullopt;
    const std::span<const std::uint8_t> bytes(raw.payload.data(), raw.size);
    if (raw.kind == WindowsTrafficJournalEtwKind::Dns) return decodeDns(raw, bytes);

    // Kernel-Network v0: PID, size, daddr, saddr, dport, sport, then transport-specific fields.
    if (raw.kind > WindowsTrafficJournalEtwKind::UdpV6) return std::nullopt;
    const bool udp = raw.kind == WindowsTrafficJournalEtwKind::UdpV4 || raw.kind == WindowsTrafficJournalEtwKind::UdpV6;
    const bool ipv6 = raw.kind == WindowsTrafficJournalEtwKind::TcpV6 || raw.kind == WindowsTrafficJournalEtwKind::UdpV6;
    const std::size_t addressBytes = ipv6 ? 16U : 4U;
    constexpr std::size_t DestinationOffset = 8U;
    const auto sourceOffset = DestinationOffset + addressBytes;
    const auto portsOffset = sourceOffset + addressBytes;
    if (bytes.size() != portsOffset + (udp ? 12U : 28U)) return std::nullopt;
    WindowsTrafficJournalFlow flow;
    flow.pid = readScalar<std::uint32_t>(bytes, 0U);
    flow.udp = udp;
    flow.unixMilliseconds = raw.unixMilliseconds;
    flow.destination.family = flow.source.family = ipv6 ? WireGuardAddressFamily::Ipv6 : WireGuardAddressFamily::Ipv4;
    std::memcpy(flow.destination.bytes.data(), bytes.data() + DestinationOffset, addressBytes);
    std::memcpy(flow.source.bytes.data(), bytes.data() + sourceOffset, addressBytes);
    flow.destinationPort = readNetworkPort(bytes, portsOffset);
    flow.sourcePort = readNetworkPort(bytes, portsOffset + sizeof(std::uint16_t));
    return flow;
}

std::unique_ptr<IWindowsTrafficJournalEtw> makeWindowsTrafficJournalEtw()
{
    return std::make_unique<WindowsTrafficJournalEtw>();
}

int runWindowsTrafficJournalCrashGuard(const int argc, wchar_t* const* argv) noexcept
{
    if (argc != 5 || !argv || !argv[1] || !argv[2] || !argv[3] || !argv[4] ||
        std::wstring_view(argv[1]) != WindowsTrafficJournalCrashGuardArgument) return ERROR_INVALID_PARAMETER;
    const auto parent = parseInheritedHandle(argv[2]);
    const auto stopEvent = parseInheritedHandle(argv[3]);
    const auto ready = parseInheritedHandle(argv[4]);
    if (!parent || !stopEvent || !ready || !sameExecutableAsParent(parent)) return ERROR_INVALID_HANDLE;
    NativeHandle mutex;
    auto status = openGuardMutex(mutex);
    if (!status) status = acquireGuardMutex(mutex.get());
    if (status) return static_cast<int>(status);

    // Holding this mutex through cleanup prevents a retiring watcher from
    // stopping a newly started trace that uses the same stable name.
    status = stopTrace();
    if (!status && !SetEvent(ready)) status = GetLastError();
    if (!status) {
        const HANDLE waiting[]{parent, stopEvent};
        const auto wait = WaitForMultipleObjects(static_cast<DWORD>(std::size(waiting)), waiting, FALSE, INFINITE);
        status = wait == WAIT_FAILED ? GetLastError() : stopTrace();
    }
    ReleaseMutex(mutex.get());
    return static_cast<int>(status);
}

} // namespace devour::agent

#endif
