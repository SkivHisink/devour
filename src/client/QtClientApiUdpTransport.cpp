#include "client/QtClientApiUdpTransport.h"

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#endif

#include <QCryptographicHash>
#include <QHostAddress>
#include <QRandomGenerator>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <array>
#include <limits>
#include <iterator>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::client {
namespace {
constexpr qsizetype MaximumInput = 1024 * 1024;
constexpr qsizetype MaximumOutput = 12 * 1024 * 1024;
constexpr std::size_t MaximumBody = 8U * 1024U * 1024U;
constexpr std::chrono::milliseconds IpcResponseReserve{500};

void wipe(QByteArray& value) noexcept
{
    volatile char* cursor = value.data();
    for (qsizetype i = 0; i < value.size(); ++i) cursor[i] = 0;
    value.clear();
}
struct WipingBytes { QByteArray value; ~WipingBytes() { wipe(value); } };

bool ascii(const QByteArray& value, bool whitespace = false)
{
    return std::ranges::all_of(value, [whitespace](unsigned char c) {
        return (c >= 32U && c <= 126U) || (whitespace && (c == '\r' || c == '\n' || c == '\t'));
    });
}
bool headerName(const QByteArray& name)
{
    return !name.isEmpty() && name.size() <= 128 && std::ranges::all_of(name, [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-';
    });
}
bool digestValid(std::string_view text)
{
    return text.size() == 64U && std::ranges::all_of(text, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
bool spkiDigestValid(const std::string_view text)
{
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (text.size() != 51U || !text.starts_with("sha256/") || text.back() != '=') return false;
    const auto encoded = text.substr(7U, 43U);
    for (const char c : encoded) if (alphabet.find(c) == std::string_view::npos) return false;
    // A 32-byte digest has four significant bits in the final base64 sextet.
    // Reject nonzero unused bits instead of silently normalising the pin.
    return (alphabet.find(encoded.back()) & 3U) == 0U;
}
void quoted(QByteArray& output, const QByteArray& value)
{
    output += '"';
    for (char c : value) {
        switch (c) {
        case '"': output += "\\\""; break;
        case '\\': output += "\\\\"; break;
        case '\r': output += "\\r"; break;
        case '\n': output += "\\n"; break;
        case '\t': output += "\\t"; break;
        default: output += c; break;
        }
    }
    output += '"';
}

bool encode(const QtClientApiUdpRequest& request, const bool diagnosticsRequest, QByteArray& output)
{
    if (!isValidClientApiTrustConfiguration(ClientApiTransportMode::Http3Udp, request.trustMode,
        std::string_view(request.trustedCaPem.constData(), static_cast<std::size_t>(request.trustedCaPem.size())),
        request.leafCertificateSha256, request.spkiSha256)) return false;
    const bool leafPin = request.trustMode == ClientApiTrustMode::LeafSha256;
    const bool spkiPin = request.trustMode == ClientApiTrustMode::SpkiSha256;
    const auto query = request.url.query(QUrl::FullyEncoded);
    const bool noticesQuery = request.method == "GET" && request.url.path() == "/v1/notices" &&
        (query == "locale=ru" || query == "locale=en" || query == "locale=zh" || query == "locale=fr" || query == "locale=de");
    const QHostAddress literal(request.url.host());
    if (request.url.scheme() != "https" || !request.url.isValid() ||
        literal.protocol() != QAbstractSocket::IPv4Protocol ||
        literal.toString() != request.url.host() || literal.isLoopback() || literal.isMulticast() ||
        !request.url.userInfo().isEmpty() || (request.url.hasQuery() && !noticesQuery) || request.url.hasFragment() ||
        request.url.port(443) < 1 || request.url.port(443) > 65535 ||
        (request.method != "GET" && request.method != "POST" && request.method != "DELETE" && request.method != "PATCH") ||
        request.body.size() > 512 * 1024 ||
        request.trustedCaPem.size() > 256 * 1024 || !ascii(request.trustedCaPem, true) ||
        request.deadline.count() < 1 || request.deadline.count() > 30000 ||
        request.maximumResponseBytes == 0U || request.maximumResponseBytes > MaximumBody ||
        request.maximumResponseHeaderBytes == 0U || request.maximumResponseHeaderBytes > 65536U ||
        request.headers.size() > 64 || (request.route && !agent::isValidLocalAgentTunnelRoute(*request.route))) return false;
    std::size_t headerBytes = 0U;
    std::set<QByteArray> names;
    for (const auto& [name, value] : request.headers) {
        headerBytes += static_cast<std::size_t>(name.size() + value.size());
        if (!headerName(name) || value.size() > 16384 || !ascii(value) || headerBytes > 32768U ||
            !names.insert(name.toLower()).second) return false;
    }
    const auto encodedUrl = request.url.toEncoded(QUrl::FullyEncoded);
    if (encodedUrl.size() > 2048 || !ascii(encodedUrl)) return false;
    // Reserve before adding any credential bytes; rejecting oversized combined
    // fields here avoids reallocating a partially populated secret JSON buffer.
    const auto quotedSize = [](const QByteArray& value) {
        return static_cast<std::size_t>(value.size()) + 2U + static_cast<std::size_t>(
            std::ranges::count_if(value, [](char c) { return c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t'; }));
    };
    std::size_t encodedMaximum = 2048U + quotedSize(encodedUrl) + quotedSize(request.trustedCaPem) +
        (static_cast<std::size_t>(request.body.size()) + 2U) / 3U * 4U;
    for (const auto& [name, value] : request.headers) encodedMaximum += 32U + quotedSize(name) + quotedSize(value);
    if (encodedMaximum > static_cast<std::size_t>(MaximumInput)) return false;
    output.reserve(MaximumInput + 1);
    if (diagnosticsRequest || spkiPin) output += "{\"schema\":3,\"method\":";
    else output += leafPin ? "{\"schema\":2,\"method\":" : "{\"schema\":1,\"method\":";
    quoted(output, request.method);
    output += ",\"url\":";
    quoted(output, encodedUrl);
    output += ",\"headers\":[";
    bool first = true;
    for (const auto& [name, value] : request.headers) {
        if (!first) output += ',';
        first = false;
        output += "{\"name\":"; quoted(output, name);
        output += ",\"value\":"; quoted(output, value); output += '}';
    }
    output += "],\"body_base64\":";
    WipingBytes encodedBody{request.body.toBase64()};
    quoted(output, encodedBody.value);
    output += ",\"ca_pem\":"; quoted(output, request.trustedCaPem);
    if (diagnosticsRequest || leafPin || spkiPin) {
        output += ",\"trust_mode\":\"";
        output += spkiPin ? "spki_sha256" : leafPin ? "leaf_sha256" : "ca";
        output += spkiPin ? "\",\"spki_sha256\":" : "\",\"leaf_sha256\":";
        quoted(output, QByteArray::fromStdString(spkiPin ? request.spkiSha256 : request.leafCertificateSha256));
    }
    const auto helperDeadline = request.deadline > IpcResponseReserve
        ? request.deadline - IpcResponseReserve
        : std::chrono::milliseconds((std::max)(std::chrono::milliseconds::rep{1}, request.deadline.count() / 2));
    output += ",\"timeout_ms\":" + QByteArray::number(static_cast<qlonglong>(helperDeadline.count()));
    output += ",\"max_response_body_bytes\":" + QByteArray::number(static_cast<qulonglong>(request.maximumResponseBytes));
    output += ",\"max_response_header_bytes\":" + QByteArray::number(static_cast<qulonglong>(request.maximumResponseHeaderBytes));
    output += ",\"route\":";
    if (request.route) {
        output += "{\"interface_id\":" + QByteArray::number(static_cast<qulonglong>(request.route->interfaceId)) + ",\"source_addresses\":[";
        first = true;
        for (const auto& source : request.route->sourceAddresses) {
            const auto value = QByteArray::fromStdString(source);
            if (!ascii(value)) return false;
            if (!first) output += ',';
            first = false;
            quoted(output, value);
        }
        output += "]}";
    } else output += "null";
    output += '}';
    return output.size() <= MaximumInput;
}

#ifdef _WIN32
class Handle {
public:
    explicit Handle(HANDLE value = nullptr) noexcept : value_(value) {}
    ~Handle() { reset(); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value_(std::exchange(other.value_, nullptr)) {}
    Handle& operator=(Handle&& other) noexcept { if (this != &other) { reset(); value_ = std::exchange(other.value_, nullptr); } return *this; }
    void reset(HANDLE value = nullptr) noexcept { if (valid()) CloseHandle(value_); value_ = value; }
    bool valid() const noexcept { return value_ && value_ != INVALID_HANDLE_VALUE; }
    HANDLE get() const noexcept { return value_; }
private:
    HANDLE value_;
};

using SteadyDeadline = std::chrono::steady_clock::time_point;

bool stopRequested(const std::stop_token& stopToken) noexcept
{
    return stopToken.stop_requested();
}

bool deadlineExpired(const SteadyDeadline deadline) noexcept
{
    return std::chrono::steady_clock::now() >= deadline;
}

std::chrono::milliseconds remainingBudget(const SteadyDeadline deadline) noexcept
{
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return std::chrono::milliseconds(0);
    return std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
}

bool shouldStop(const std::stop_token& stopToken, const SteadyDeadline deadline) noexcept
{
    return stopRequested(stopToken) || deadlineExpired(deadline);
}

enum class IoState { NotIssued, Pending, TerminalSuccess, TerminalFailure };

struct OverlappedIo {
    Handle event;
    OVERLAPPED state{};
    IoState status{IoState::NotIssued};
    bool cancelRequested{false};

    bool initialize() noexcept
    {
        event.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!event.valid()) return false;
        prepare();
        return true;
    }

    void prepare() noexcept
    {
        ResetEvent(event.get());
        ZeroMemory(&state, sizeof(state));
        state.hEvent = event.get();
        status = IoState::NotIssued;
        cancelRequested = false;
    }

    bool pending() const noexcept { return status == IoState::Pending; }
    bool terminal() const noexcept { return status != IoState::Pending; }
};

struct Pipe { Handle parent; Handle child; OverlappedIo connect; };

struct UdpOperation {
    QByteArray input;
    QByteArray output;
    std::array<char, 16384> scratch{};
    std::vector<Handle> locks;
    Pipe in;
    Pipe out;
    Handle job;
    Handle process;
    Handle thread;
    Handle nullError;
    OverlappedIo write;
    OverlappedIo read;
    qsizetype sent{0};
    bool eof{false};
    bool terminationRequested{false};
    bool quarantined{false};

    ~UdpOperation()
    {
        wipe(input);
        wipe(output);
        volatile char* data = scratch.data();
        for (std::size_t i = 0; i < scratch.size(); ++i) data[i] = 0;
    }

    bool initialize()
    {
        return in.connect.initialize() && out.connect.initialize() && write.initialize() && read.initialize();
    }

    bool allIoTerminal() const noexcept
    {
        return in.connect.terminal() && out.connect.terminal() && write.terminal() && read.terminal();
    }

    bool processTerminal() const noexcept
    {
        return !process.valid() || WaitForSingleObject(process.get(), 0) == WAIT_OBJECT_0;
    }

    bool releasable() const noexcept
    {
        return allIoTerminal() && processTerminal();
    }
};

void pollIo(OverlappedIo& io, const Handle& handle) noexcept
{
    if (!io.pending() || !handle.valid()) return;
    DWORD transferred = 0;
    if (GetOverlappedResult(handle.get(), &io.state, &transferred, FALSE)) io.status = IoState::TerminalSuccess;
    else {
        const auto error = GetLastError();
        if (error == ERROR_OPERATION_ABORTED || error == ERROR_BROKEN_PIPE ||
            error == ERROR_NO_DATA || error == ERROR_PIPE_NOT_CONNECTED) io.status = IoState::TerminalFailure;
    }
}

void pollOperation(UdpOperation& operation) noexcept
{
    pollIo(operation.in.connect, operation.in.parent);
    pollIo(operation.out.connect, operation.out.parent);
    pollIo(operation.write, operation.in.parent);
    pollIo(operation.read, operation.out.parent);
}

class UdpOperationRegistry {
public:
    UdpOperation* reserve(const std::stop_token& stopToken, const SteadyDeadline deadline,
        QtClientApiUdpLocalFailure& failure, std::uint32_t& nativeError)
    {
        failure = QtClientApiUdpLocalFailure::HelperBusy;
        if (owner_.test_and_set(std::memory_order_acquire)) return nullptr;
        struct Reservation {
            std::atomic_flag& owner; bool transferred{false};
            ~Reservation() { if (!transferred) owner.clear(std::memory_order_release); }
        } reservation{owner_};
        // Exclusive admission is fail-fast; there is no manager mutex held
        // across native polling, wiping or close calls.
        if (slot_) {
            // A cancelled child/OVERLAPPED can finish just after the caller's
            // final drain. Give that owned quarantine one bounded reap window
            // instead of poisoning the next request. Never overlap helpers or
            // free buffers still referenced by pending native I/O.
            const auto reapDeadline = (std::min)(deadline,
                std::chrono::steady_clock::now() + std::chrono::milliseconds(200));
            for (;;) {
                pollOperation(*slot_);
                if (slot_->releasable() || !slot_->quarantined || shouldStop(stopToken, reapDeadline)) break;
                const auto remaining = remainingBudget(reapDeadline);
                if (remaining.count() < 1) break;
                Sleep(static_cast<DWORD>((std::min)(remaining, std::chrono::milliseconds(5)).count()));
            }
            if (!slot_->releasable()) return nullptr;
            slot_.reset();
        }
        auto pending = std::make_unique<UdpOperation>();
        if (!pending->initialize()) {
            failure = QtClientApiUdpLocalFailure::HelperPreExecutionIo; nativeError = GetLastError(); return nullptr;
        }
        slot_ = std::move(pending);
        reservation.transferred = true;
        return slot_.get();
    }
    void complete(UdpOperation* operation) noexcept
    {
        // The admitted operation owns this fixed slot until this publication.
        if (slot_.get() == operation) {
            if (operation->releasable()) slot_.reset();
            else operation->quarantined = true;
        }
        owner_.clear(std::memory_order_release);
    }
private:
    std::atomic_flag owner_ = ATOMIC_FLAG_INIT;
    std::unique_ptr<UdpOperation> slot_;
};

UdpOperationRegistry& udpRegistry()
{
    static auto* registry = new UdpOperationRegistry();
    return *registry;
}

bool lockExecutable(const QtClientApiUdpConfiguration& config, std::vector<Handle>& locks,
    const std::stop_token& stopToken, const SteadyDeadline deadline,
    QtClientApiUdpLocalFailure& failure, std::uint32_t& nativeError)
{
    failure = QtClientApiUdpLocalFailure::HelperPath;
    const auto& path = config.helperPath;
    const auto native = path.native();
    if (shouldStop(stopToken, deadline)) return false;
    if (!digestValid(config.expectedSha256) || native.size() < 7U || native.size() > 32000U ||
        !path.is_absolute() || native[1] != L':' || native[2] != L'\\' ||
        !((native[0] >= L'A' && native[0] <= L'Z') || (native[0] >= L'a' && native[0] <= L'z')) ||
        native[0] == L'W' || native[0] == L'w' || native.find_first_of(L"/\"*?<>|") != std::wstring::npos ||
        native.find(L':', 2U) != std::wstring::npos || native.find(L'\0') != std::wstring::npos ||
        GetDriveTypeW(path.root_path().c_str()) != DRIVE_FIXED || path.extension() != L".exe") return false;
    auto current = path.root_path();
    for (const auto& part : path.relative_path()) {
        const auto name = part.native();
        if (name.empty() || name == L"." || name == L".." || name.back() == L'.' || name.back() == L' ') return false;
        current /= part;
        const bool leaf = current == path;
        Handle handle(CreateFileW(current.c_str(), leaf ? GENERIC_READ : FILE_READ_ATTRIBUTES,
            leaf ? FILE_SHARE_READ : FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | (leaf ? FILE_FLAG_SEQUENTIAL_SCAN : FILE_FLAG_BACKUP_SEMANTICS), nullptr));
        if (!handle.valid()) {
            nativeError = GetLastError();
            failure = nativeError == ERROR_FILE_NOT_FOUND || nativeError == ERROR_PATH_NOT_FOUND
                ? QtClientApiUdpLocalFailure::HelperMissing : QtClientApiUdpLocalFailure::HelperAccess;
            return false;
        }
        BY_HANDLE_FILE_INFORMATION info{};
        SetLastError(ERROR_SUCCESS);
        if (GetFileType(handle.get()) != FILE_TYPE_DISK) {
            const auto error = GetLastError(); nativeError = error ? error : ERROR_INVALID_DATA; return false;
        }
        if (!GetFileInformationByHandle(handle.get(), &info)) { nativeError = GetLastError(); return false; }
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) == leaf) return false;
        if (leaf) {
            failure = QtClientApiUdpLocalFailure::HelperIntegrity;
            if (info.nNumberOfLinks != 1U || info.nFileSizeHigh || info.nFileSizeLow == 0U || info.nFileSizeLow > 256U * 1024U * 1024U) return false;
            QCryptographicHash hash(QCryptographicHash::Sha256);
            std::array<char, 65536> chunk{};
            DWORD received = 0;
            for (;;) {
                if (shouldStop(stopToken, deadline)) return false;
                if (!ReadFile(handle.get(), chunk.data(), static_cast<DWORD>(chunk.size()), &received, nullptr)) {
                    failure = QtClientApiUdpLocalFailure::HelperPreExecutionIo; nativeError = GetLastError(); return false;
                }
                if (received == 0U) break;
                hash.addData(QByteArrayView(chunk.data(), received));
            }
            if (hash.result().toHex().toStdString() != config.expectedSha256) return false;
        }
        locks.push_back(std::move(handle));
    }
    if (locks.empty()) return false;
    failure = QtClientApiUdpLocalFailure::None;
    return true;
}

class PrivatePipeSecurity {
public:
    bool initialize(std::uint32_t& nativeError)
    {
        const auto refused = [&nativeError] { nativeError = GetLastError(); return false; };
        Handle token;
        HANDLE raw = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return refused();
        token.reset(raw);
        DWORD bytes = 0;
        GetTokenInformation(token.get(), TokenUser, nullptr, 0, &bytes);
        if (!bytes) return refused();
        std::vector<unsigned char> user(bytes);
        if (!GetTokenInformation(token.get(), TokenUser, user.data(), bytes, &bytes)) return refused();
        auto* sid = reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid;
        std::array<unsigned char, SECURITY_MAX_SID_SIZE> system{};
        DWORD systemBytes = static_cast<DWORD>(system.size());
        if (!IsValidSid(sid)) { nativeError = ERROR_INVALID_SID; return false; }
        if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(), &systemBytes)) return refused();
        acl_.resize(sizeof(ACL) + 2U * (sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD)) + GetLengthSid(sid) + systemBytes);
        auto* acl = reinterpret_cast<ACL*>(acl_.data());
        if (!InitializeAcl(acl, static_cast<DWORD>(acl_.size()), ACL_REVISION) ||
            !AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, sid) ||
            !AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, system.data()) ||
            !InitializeSecurityDescriptor(&descriptor_, SECURITY_DESCRIPTOR_REVISION) ||
            !SetSecurityDescriptorDacl(&descriptor_, TRUE, acl, FALSE) ||
            !SetSecurityDescriptorControl(&descriptor_, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) return refused();
        attributes_ = {sizeof(SECURITY_ATTRIBUTES), &descriptor_, FALSE};
        return true;
    }
    SECURITY_ATTRIBUTES* get() noexcept { return &attributes_; }
private:
    std::vector<unsigned char> acl_;
    SECURITY_DESCRIPTOR descriptor_{};
    SECURITY_ATTRIBUTES attributes_{};
};

bool connectPipe(Pipe& result, std::uint32_t& nativeError)
{
    result.connect.prepare();
    if (ConnectNamedPipe(result.parent.get(), &result.connect.state)) {
        result.connect.status = IoState::TerminalSuccess;
        return true;
    }
    const auto error = GetLastError();
    if (error == ERROR_PIPE_CONNECTED) {
        result.connect.status = IoState::TerminalSuccess;
        if (!SetEvent(result.connect.event.get())) { nativeError = GetLastError(); return false; }
        return true;
    }
    if (error == ERROR_IO_PENDING) {
        result.connect.status = IoState::Pending;
        nativeError = error;
        return false;
    }
    result.connect.status = IoState::TerminalFailure;
    nativeError = error;
    return false;
}

bool pipe(Pipe& result, bool input, std::uint32_t& nativeError)
{
    const auto token = QByteArray::number(QRandomGenerator::system()->generate64(), 16) +
        QByteArray::number(QRandomGenerator::system()->generate64(), 16);
    const auto name = L"\\\\.\\pipe\\DevourClientApiUdp." + std::to_wstring(GetCurrentProcessId()) +
        L"." + QString::fromLatin1(token).toStdWString();
    PrivatePipeSecurity privateSecurity;
    if (!privateSecurity.initialize(nativeError)) return false;
    result.parent.reset(CreateNamedPipeW(name.c_str(), (input ? PIPE_ACCESS_OUTBOUND : PIPE_ACCESS_INBOUND) |
        FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, privateSecurity.get()));
    if (!result.parent.valid()) { nativeError = GetLastError(); return false; }
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    result.child.reset(CreateFileW(name.c_str(), input ? GENERIC_READ : GENERIC_WRITE, 0,
        &security, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!result.child.valid()) { nativeError = GetLastError(); return false; }
    if (!connectPipe(result, nativeError)) return false;
    // No name is exposed to the child: only this already connected inherited
    // handle is transferred. The unpredictable first-instance name is local.
    DWORD pid = 0;
    if (!GetNamedPipeClientProcessId(result.parent.get(), &pid)) { nativeError = GetLastError(); return false; }
    if (pid != GetCurrentProcessId()) { nativeError = ERROR_ACCESS_DENIED; return false; }
    return true;
}

void requestOperationStop(UdpOperation& operation) noexcept
{
    if (!operation.terminationRequested) {
        operation.terminationRequested = true;
        if (operation.job.valid()) TerminateJobObject(operation.job.get(), 1U);
        if (operation.process.valid() && WaitForSingleObject(operation.process.get(), 0) != WAIT_OBJECT_0)
            TerminateProcess(operation.process.get(), 1U);
    }
    auto cancel = [](const Handle& handle, OverlappedIo& io) noexcept {
        if (io.pending() && handle.valid() && !io.cancelRequested) {
            io.cancelRequested = true;
            CancelIoEx(handle.get(), &io.state);
        }
    };
    cancel(operation.in.parent, operation.in.connect);
    cancel(operation.out.parent, operation.out.connect);
    cancel(operation.in.parent, operation.write);
    cancel(operation.out.parent, operation.read);
}

void drainOperation(UdpOperation& operation, const SteadyDeadline callerDeadline) noexcept
{
    requestOperationStop(operation);
    const auto drainBudget = (std::min)(std::chrono::milliseconds(20), remainingBudget(callerDeadline));
    const auto drainDeadline = std::chrono::steady_clock::now() + drainBudget;
    for (;;) {
        pollOperation(operation);
        if (operation.releasable() || drainBudget.count() <= 0) return;
        const auto left = remainingBudget(drainDeadline);
        if (left.count() <= 0) return;
        Sleep(static_cast<DWORD>((std::min)(std::chrono::milliseconds(5), left).count()));
    }
}

enum class ExecuteOutcome { Success, Unavailable, Cancelled };

ExecuteOutcome execute(const QtClientApiUdpConfiguration& configuration, QByteArray&& input,
    const SteadyDeadline deadline, const std::stop_token& stopToken, QByteArray& output,
    QtClientApiUdpLocalFailure& failure, std::uint32_t& nativeError,
    std::optional<std::uint32_t>& helperExitCode)
{
    failure = QtClientApiUdpLocalFailure::Deadline;
    if (shouldStop(stopToken, deadline)) return stopRequested(stopToken) ? ExecuteOutcome::Cancelled : ExecuteOutcome::Unavailable;
    auto* operation = udpRegistry().reserve(stopToken, deadline, failure, nativeError);
    if (!operation) {
        if (deadlineExpired(deadline)) failure = QtClientApiUdpLocalFailure::Deadline;
        return stopRequested(stopToken) ? ExecuteOutcome::Cancelled : ExecuteOutcome::Unavailable;
    }
    struct OperationFinalizer {
        UdpOperation* operation; SteadyDeadline deadline;
        ~OperationFinalizer() {
            if (operation) { drainOperation(*operation, deadline); udpRegistry().complete(operation); }
        }
    } finalizer{operation, deadline};
    operation->input = std::move(input);
    operation->input.detach();
    operation->output.reserve(MaximumOutput + 1);

    auto finish = [&](const ExecuteOutcome outcome) noexcept {
        // Inspect the owned child before drainOperation can terminate it.
        // ERROR_PROCESS_ABORTED is the Win32 failure class; retain the actual
        // child exit code separately rather than losing the local cause.
        if (outcome == ExecuteOutcome::Unavailable && !operation->terminationRequested &&
            failure == QtClientApiUdpLocalFailure::HelperIo &&
            operation->process.valid() && WaitForSingleObject(operation->process.get(), 0) == WAIT_OBJECT_0) {
            DWORD exitCode = 0U;
            if (GetExitCodeProcess(operation->process.get(), &exitCode) && exitCode != 0U) {
                failure = QtClientApiUdpLocalFailure::HelperExited;
                nativeError = ERROR_PROCESS_ABORTED;
                helperExitCode = exitCode;
            }
        }
        if (outcome == ExecuteOutcome::Unavailable && deadlineExpired(deadline)) failure = QtClientApiUdpLocalFailure::Deadline;
        if (outcome == ExecuteOutcome::Success) failure = QtClientApiUdpLocalFailure::None;
        if (outcome != ExecuteOutcome::Success || !operation->releasable()) drainOperation(*operation, deadline);
        output = std::move(operation->output);
        udpRegistry().complete(operation);
        finalizer.operation = nullptr;
        return outcome;
    };

    if (!lockExecutable(configuration, operation->locks, stopToken, deadline, failure, nativeError))
        return finish(stopRequested(stopToken) ? ExecuteOutcome::Cancelled : ExecuteOutcome::Unavailable);
    failure = QtClientApiUdpLocalFailure::HelperPreExecutionIo;
    if (shouldStop(stopToken, deadline)) return finish(stopRequested(stopToken) ? ExecuteOutcome::Cancelled : ExecuteOutcome::Unavailable);
    if (!pipe(operation->in, true, nativeError) || !pipe(operation->out, false, nativeError))
        return finish(stopRequested(stopToken) ? ExecuteOutcome::Cancelled : ExecuteOutcome::Unavailable);
    operation->job.reset(CreateJobObjectW(nullptr, nullptr));
    if (!operation->job.valid()) { nativeError = GetLastError(); return finish(ExecuteOutcome::Unavailable); }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    if (!SetInformationJobObject(operation->job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
        { nativeError = GetLastError(); return finish(ExecuteOutcome::Unavailable); }
    if (shouldStop(stopToken, deadline)) return finish(stopRequested(stopToken) ? ExecuteOutcome::Cancelled : ExecuteOutcome::Unavailable);
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    operation->nullError.reset(CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &security, OPEN_EXISTING, 0, nullptr));
    if (!operation->nullError.valid()) { nativeError = GetLastError(); return finish(ExecuteOutcome::Unavailable); }
    SIZE_T attributeBytes = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attributeBytes);
    if (!attributeBytes) { nativeError = GetLastError(); return finish(ExecuteOutcome::Unavailable); }
    std::vector<unsigned char> attributes(attributeBytes);
    auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());
    if (!InitializeProcThreadAttributeList(list, 1, 0, &attributeBytes)) {
        nativeError = GetLastError(); return finish(ExecuteOutcome::Unavailable);
    }
    struct AttributesGuard { LPPROC_THREAD_ATTRIBUTE_LIST list; ~AttributesGuard() { DeleteProcThreadAttributeList(list); } } attributeGuard{list};
    std::array<HANDLE, 3> inherited{operation->in.child.get(), operation->out.child.get(), operation->nullError.get()};
    if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited.data(), sizeof(inherited), nullptr, nullptr))
        { nativeError = GetLastError(); return finish(ExecuteOutcome::Unavailable); }
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.StartupInfo.wShowWindow = SW_HIDE;
    startup.StartupInfo.hStdInput = operation->in.child.get();
    startup.StartupInfo.hStdOutput = operation->out.child.get();
    startup.StartupInfo.hStdError = operation->nullError.get();
    startup.lpAttributeList = list;
    std::array<wchar_t, 32768> windowsDirectory{};
    const auto windowsLength = GetWindowsDirectoryW(windowsDirectory.data(), static_cast<UINT>(windowsDirectory.size()));
    if (!windowsLength || windowsLength >= windowsDirectory.size()) {
        nativeError = !windowsLength ? GetLastError() : ERROR_INSUFFICIENT_BUFFER;
        return finish(ExecuteOutcome::Unavailable);
    }
    const std::wstring systemRoot(windowsDirectory.data(), windowsLength);
    std::wstring environment = L"SystemRoot=" + systemRoot;
    environment.push_back(L'\0'); environment += L"WINDIR=" + systemRoot;
    environment.push_back(L'\0'); environment.push_back(L'\0');
    auto command = L"\"" + configuration.helperPath.native() + L"\" --stdio-json-v1";
    PROCESS_INFORMATION processInformation{};
    if (shouldStop(stopToken, deadline)) return finish(stopRequested(stopToken) ? ExecuteOutcome::Cancelled : ExecuteOutcome::Unavailable);
    if (!CreateProcessW(configuration.helperPath.c_str(), command.data(), nullptr, nullptr, TRUE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
        environment.data(), systemRoot.c_str(), &startup.StartupInfo, &processInformation)) {
        failure = QtClientApiUdpLocalFailure::HelperStart; nativeError = GetLastError();
        return finish(ExecuteOutcome::Unavailable);
    }
    operation->process.reset(processInformation.hProcess);
    operation->thread.reset(processInformation.hThread);
    if (!AssignProcessToJobObject(operation->job.get(), operation->process.get())) {
        nativeError = GetLastError(); return finish(ExecuteOutcome::Unavailable);
    }
    if (ResumeThread(operation->thread.get()) == static_cast<DWORD>(-1)) {
        nativeError = GetLastError(); return finish(ExecuteOutcome::Unavailable);
    }
    // Only this boundary changes delivery from proven impossible to unknown.
    failure = QtClientApiUdpLocalFailure::HelperIo;
    operation->thread.reset(); operation->in.child.reset(); operation->out.child.reset(); operation->nullError.reset();
    while (!operation->eof) {
        if (shouldStop(stopToken, deadline)) return finish(stopRequested(stopToken) ? ExecuteOutcome::Cancelled : ExecuteOutcome::Unavailable);
        if (operation->in.parent.valid() && !operation->write.pending()) {
            if (operation->sent == operation->input.size()) operation->in.parent.reset();
            else {
                operation->write.prepare();
                DWORD size = 0;
                const auto count = static_cast<DWORD>((std::min)(qsizetype{16384}, operation->input.size() - operation->sent));
                if (WriteFile(operation->in.parent.get(), operation->input.constData() + operation->sent, count, &size, &operation->write.state))
                    operation->sent += size;
                else {
                    const auto error = GetLastError();
                    if (error == ERROR_IO_PENDING) operation->write.status = IoState::Pending;
                    else { nativeError = error; return finish(ExecuteOutcome::Unavailable); }
                }
            }
        }
        if (!operation->read.pending()) {
            operation->read.prepare();
            DWORD size = 0;
            if (ReadFile(operation->out.parent.get(), operation->scratch.data(), static_cast<DWORD>(operation->scratch.size()), &size,
                    &operation->read.state)) {
                if (operation->output.size() + size > MaximumOutput) {
                    nativeError = ERROR_BUFFER_OVERFLOW; return finish(ExecuteOutcome::Unavailable);
                }
                operation->output.append(operation->scratch.data(), size);
                if (size == 0U) operation->eof = true;
            } else {
                const auto error = GetLastError();
                if (error == ERROR_IO_PENDING) operation->read.status = IoState::Pending;
                else if (error == ERROR_BROKEN_PIPE) operation->eof = true;
                else { nativeError = error; return finish(ExecuteOutcome::Unavailable); }
            }
        }
        if (operation->write.pending() && WaitForSingleObject(operation->write.event.get(), 0) == WAIT_OBJECT_0) {
            DWORD size = 0;
            if (!GetOverlappedResult(operation->in.parent.get(), &operation->write.state, &size, FALSE)) {
                nativeError = GetLastError(); return finish(ExecuteOutcome::Unavailable);
            }
            if (size == 0U) { nativeError = ERROR_NO_DATA; return finish(ExecuteOutcome::Unavailable); }
            operation->sent += size; operation->write.status = IoState::TerminalSuccess;
        }
        if (operation->read.pending() && WaitForSingleObject(operation->read.event.get(), 0) == WAIT_OBJECT_0) {
            DWORD size = 0;
            if (!GetOverlappedResult(operation->out.parent.get(), &operation->read.state, &size, FALSE)) {
                const auto error = GetLastError();
                if (error != ERROR_BROKEN_PIPE) { nativeError = error; return finish(ExecuteOutcome::Unavailable); }
                operation->eof = true;
                operation->read.status = IoState::TerminalFailure;
            } else {
                if (operation->output.size() + size > MaximumOutput) {
                    nativeError = ERROR_BUFFER_OVERFLOW; return finish(ExecuteOutcome::Unavailable);
                }
                operation->output.append(operation->scratch.data(), size);
                if (size == 0U) operation->eof = true;
                operation->read.status = IoState::TerminalSuccess;
            }
        }
        if (!operation->eof) {
            std::array<HANDLE, 2> events{operation->read.event.get(), operation->write.event.get()};
            const DWORD count = operation->write.pending() ? 2U : 1U;
            if (WaitForMultipleObjects(count, events.data(), FALSE, 5) == WAIT_FAILED) {
                nativeError = GetLastError(); return finish(ExecuteOutcome::Unavailable);
            }
        }
    }
    DWORD exitCode = 1;
    for (;;) {
        const auto waited = WaitForSingleObject(operation->process.get(), 0);
        if (waited == WAIT_OBJECT_0) break;
        if (waited == WAIT_FAILED) { nativeError = GetLastError(); return finish(ExecuteOutcome::Unavailable); }
        if (shouldStop(stopToken, deadline)) return finish(stopRequested(stopToken) ? ExecuteOutcome::Cancelled : ExecuteOutcome::Unavailable);
        const auto left = remainingBudget(deadline);
        if (left.count() <= 0) return finish(ExecuteOutcome::Unavailable);
        Sleep(static_cast<DWORD>((std::min)(std::chrono::milliseconds(5), left).count()));
    }
    if (operation->sent != operation->input.size()) { nativeError = ERROR_NO_DATA; return finish(ExecuteOutcome::Unavailable); }
    if (!GetExitCodeProcess(operation->process.get(), &exitCode)) {
        nativeError = GetLastError(); return finish(ExecuteOutcome::Unavailable);
    }
    if (exitCode != 0U) {
        failure = QtClientApiUdpLocalFailure::HelperExited;
        nativeError = ERROR_PROCESS_ABORTED;
        helperExitCode = exitCode;
        return finish(ExecuteOutcome::Unavailable);
    }
    return finish(ExecuteOutcome::Success);
}
#endif

using Json = nlohmann::json;
void wipeJson(Json& value) noexcept
{
    if (value.is_string()) {
        auto& text = value.get_ref<std::string&>();
        volatile char* data = text.data();
        for (std::size_t i = 0; i < text.size(); ++i) data[i] = 0;
    } else if (value.is_structured()) for (auto& item : value) wipeJson(item);
}
bool exact(const Json& value, std::initializer_list<const char*> names)
{
    return value.is_object() && value.size() == names.size() &&
        std::all_of(names.begin(), names.end(), [&](const char* name) { return value.contains(name); });
}
bool readUint32(const Json& document, const char* name, std::uint32_t& output)
{
    if (!document.contains(name) || !document[name].is_number_unsigned() ||
        document[name].get<std::uint64_t>() > (std::numeric_limits<std::uint32_t>::max)()) return false;
    output = document[name].get<std::uint32_t>();
    return true;
}
bool readUint64(const Json& document, const char* name, std::uint64_t& output)
{
    if (!document.contains(name) || !document[name].is_number_unsigned()) return false;
    output = document[name].get<std::uint64_t>();
    return true;
}
bool decodeDiagnostics(const Json& document, QtClientApiUdpDiagnostics& diagnostics)
{
    return readUint64(document, "udp_sent_datagrams", diagnostics.sentDatagrams) &&
        readUint64(document, "udp_write_attempts", diagnostics.writeAttempts) &&
        readUint64(document, "udp_write_errors", diagnostics.writeErrors) &&
        readUint64(document, "udp_raw_received_datagrams", diagnostics.rawReceivedDatagrams) &&
        readUint64(document, "udp_accepted_datagrams", diagnostics.acceptedDatagrams) &&
        readUint64(document, "udp_rejected_peer_datagrams", diagnostics.rejectedPeerDatagrams) &&
        readUint32(document, "udp_first_sent_ms", diagnostics.firstSentMilliseconds) &&
        readUint32(document, "udp_first_raw_received_ms", diagnostics.firstRawReceivedMilliseconds) &&
        readUint32(document, "udp_first_accepted_ms", diagnostics.firstAcceptedMilliseconds) &&
        readUint32(document, "udp_socket_mode", diagnostics.socketMode) &&
        readUint32(document, "udp_failure_stage", diagnostics.failureStage) &&
        diagnostics.socketMode <= 2U && diagnostics.failureStage <= 7U &&
        diagnostics.sentDatagrams <= diagnostics.writeAttempts &&
        diagnostics.writeErrors <= diagnostics.writeAttempts &&
        diagnostics.sentDatagrams <= diagnostics.writeAttempts - diagnostics.writeErrors &&
        diagnostics.acceptedDatagrams <= diagnostics.rawReceivedDatagrams &&
        diagnostics.rejectedPeerDatagrams <= diagnostics.rawReceivedDatagrams &&
        diagnostics.acceptedDatagrams <= diagnostics.rawReceivedDatagrams - diagnostics.rejectedPeerDatagrams &&
        diagnostics.sentDatagrams <= 1000000U && diagnostics.rawReceivedDatagrams <= 1000000U;
}
QtClientApiUdpResponse decode(const QByteArray& output, const QtClientApiUdpRequest& request)
{
    QtClientApiUdpResponse result;
    result.error = QtClientApiUdpError::InvalidResponse;
    std::vector<std::set<std::string>> keys;
    auto document = Json::parse(output.constData(), output.constData() + output.size(),
        [&](int depth, Json::parse_event_t event, Json& parsed) {
            if (depth > 6) throw std::runtime_error("invalid helper response");
            if (event == Json::parse_event_t::object_start) keys.emplace_back();
            else if (event == Json::parse_event_t::object_end) keys.pop_back();
            else if (event == Json::parse_event_t::key && !keys.back().insert(parsed.get<std::string>()).second)
                throw std::runtime_error("invalid helper response");
            return true;
        });
    struct JsonGuard { Json& document; ~JsonGuard() { wipeJson(document); } } guard{document};
    if (!document["schema"].is_number_unsigned() ||
        !document["status"].is_number_unsigned() || !document["headers"].is_array() ||
        !document["body_base64"].is_string() || !document["error_code"].is_string()) return result;
    const auto schema = document["schema"].get<std::uint64_t>();
    if (schema == 1U) {
        if (!exact(document, {"schema", "status", "headers", "body_base64", "error_code"})) return result;
    } else if (schema == 2U) {
        if (!exact(document, {"schema", "status", "headers", "body_base64", "error_code",
                "udp_sent_datagrams", "udp_write_attempts", "udp_write_errors", "udp_raw_received_datagrams",
                "udp_accepted_datagrams", "udp_rejected_peer_datagrams", "udp_first_sent_ms", "udp_first_raw_received_ms",
                "udp_first_accepted_ms", "udp_socket_mode", "udp_failure_stage"}) ||
            !decodeDiagnostics(document, result.diagnostics)) return result;
        result.diagnosticsAvailable = true;
    } else {
        return result;
    }
    const auto& error = document["error_code"].get_ref<const std::string&>();
    const auto& encoded = document["body_base64"].get_ref<const std::string&>();
    if (error != "none") {
        constexpr std::array<std::string_view, 13> errors{"invalid_request", "invalid_url", "invalid_headers", "invalid_ca",
            "route_unavailable", "unsupported_route", "deadline", "tls_verification", "http3_unavailable", "response_too_large",
            "redirect_rejected", "cancelled", "internal"};
        static_assert(errors.size() == static_cast<std::size_t>(QtClientApiUdpHelperError::Internal));
        const auto admitted = std::ranges::find(errors, error);
        if (admitted == errors.end() || document["status"] != 0 ||
            !document["headers"].empty() || !encoded.empty()) return result;
        result.helperError = static_cast<QtClientApiUdpHelperError>(1U + std::distance(errors.begin(), admitted));
        result.error = error == "cancelled" ? QtClientApiUdpError::Cancelled :
            error == "response_too_large" || error == "redirect_rejected"
                ? QtClientApiUdpError::InvalidResponse : QtClientApiUdpError::Unavailable;
        result.legacyInvalidRequest = schema == 1U && error == "invalid_request";
        return result;
    }
    if (document["status"] < 100U || document["status"] > 599U || document["headers"].size() > 128U ||
        encoded.size() > (request.maximumResponseBytes + 2U) / 3U * 4U) return result;
    std::size_t headerBytes = 0;
    for (const auto& header : document["headers"]) {
        if (!exact(header, {"name", "value"}) || !header["name"].is_string() || !header["value"].is_string()) return result;
        const auto name = QByteArray::fromStdString(header["name"].get_ref<const std::string&>());
        const auto value = QByteArray::fromStdString(header["value"].get_ref<const std::string&>());
        headerBytes += static_cast<std::size_t>(name.size() + value.size());
        if (!headerName(name) || !ascii(value) || headerBytes > request.maximumResponseHeaderBytes) return result;
        result.headers.emplace_back(name, value);
    }
    WipingBytes base64{QByteArray(encoded.data(), static_cast<qsizetype>(encoded.size()))};
    auto decoded = QByteArray::fromBase64Encoding(base64.value, QByteArray::AbortOnBase64DecodingErrors);
    if (!decoded || static_cast<std::size_t>(decoded.decoded.size()) > request.maximumResponseBytes) { wipe(decoded.decoded); return result; }
    WipingBytes canonical{decoded.decoded.toBase64()};
    if (canonical.value != base64.value) { wipe(decoded.decoded); return result; }
    result.body = std::move(decoded.decoded);
    result.status = document["status"].get<int>();
    result.error = QtClientApiUdpError::None;
    return result;
}
} // namespace

bool qtClientApiUdpRequestKnownNotDelivered(const QtClientApiUdpResponse& response) noexcept
{
    if (response.error != QtClientApiUdpError::Unavailable) return false;
    switch (response.localFailure) {
    case QtClientApiUdpLocalFailure::RequestInvalid:
    case QtClientApiUdpLocalFailure::HelperPath:
    case QtClientApiUdpLocalFailure::HelperMissing:
    case QtClientApiUdpLocalFailure::HelperAccess:
    case QtClientApiUdpLocalFailure::HelperIntegrity:
    case QtClientApiUdpLocalFailure::HelperBusy:
    case QtClientApiUdpLocalFailure::HelperStart:
    case QtClientApiUdpLocalFailure::HelperPreExecutionIo:
    case QtClientApiUdpLocalFailure::UnsupportedPlatform:
        return true;
    default:
        break;
    }
    // The helper uses Dial (no 0-RTT). Without any sent datagram, or without
    // an accepted datagram while establishing the connection, HTTP delivery
    // is impossible. Round-trip/body errors after handshake stay ambiguous.
    constexpr std::uint32_t DialFailureStage = 3U;
    return response.diagnosticsAvailable &&
        (response.diagnostics.sentDatagrams == 0U ||
            (response.helperError == QtClientApiUdpHelperError::TlsVerification &&
                response.diagnostics.failureStage == DialFailureStage) ||
            (response.diagnostics.acceptedDatagrams == 0U &&
                response.diagnostics.failureStage >= 1U &&
                response.diagnostics.failureStage <= 4U));
}

bool qtClientApiUdpRequestMayRetryOverHttps(
    const QtClientApiUdpResponse& response, const bool replaySafeRequest) noexcept
{
    return qtClientApiUdpRequestKnownNotDelivered(response) ||
        (response.error == QtClientApiUdpError::Unavailable && replaySafeRequest);
}

bool isValidClientApiTrustConfiguration(const ClientApiTransportMode transportMode,
    const ClientApiTrustMode trustMode, const std::string_view trustedCaPem,
    const std::string_view leafCertificateSha256, const std::string_view spkiPin) noexcept
{
    if (transportMode != ClientApiTransportMode::HttpsTcp && transportMode != ClientApiTransportMode::Http3Udp) return false;
    switch (trustMode) {
    case ClientApiTrustMode::CertificateAuthority:
        return leafCertificateSha256.empty() && spkiPin.empty() &&
            (transportMode != ClientApiTransportMode::Http3Udp || !trustedCaPem.empty());
    case ClientApiTrustMode::LeafSha256:
        return transportMode == ClientApiTransportMode::Http3Udp && trustedCaPem.empty() && spkiPin.empty() && digestValid(leafCertificateSha256);
    case ClientApiTrustMode::SpkiSha256:
        return trustedCaPem.empty() && leafCertificateSha256.empty() && spkiDigestValid(spkiPin);
    default:
        return false;
    }
}

QtClientApiUdpRequest::~QtClientApiUdpRequest()
{
    wipe(body);
    for (auto& header : headers) wipe(header.second);
}
QtClientApiUdpResponse::QtClientApiUdpResponse(QtClientApiUdpResponse&& other) noexcept
    : status(other.status), headers(std::move(other.headers)), body(std::move(other.body)), error(other.error),
      helperError(other.helperError),
      localFailure(other.localFailure), nativeError(other.nativeError),
      helperExitCode(other.helperExitCode),
      diagnosticsAvailable(other.diagnosticsAvailable), legacyInvalidRequest(other.legacyInvalidRequest),
      diagnostics(other.diagnostics) {}
QtClientApiUdpResponse& QtClientApiUdpResponse::operator=(QtClientApiUdpResponse&& other) noexcept
{
    if (this != &other) {
        wipe(body); status = other.status; headers = std::move(other.headers); body = std::move(other.body);
        error = other.error; helperError = other.helperError; diagnosticsAvailable = other.diagnosticsAvailable;
        localFailure = other.localFailure; nativeError = other.nativeError;
        helperExitCode = other.helperExitCode;
        legacyInvalidRequest = other.legacyInvalidRequest; diagnostics = other.diagnostics;
    }
    return *this;
}
QtClientApiUdpResponse::~QtClientApiUdpResponse() { wipe(body); }

QtClientApiUdpResponse performQtClientApiUdpRequest(const QtClientApiUdpConfiguration& configuration,
    const QtClientApiUdpRequest& request) noexcept
{
    try {
#ifdef _WIN32
        auto normalized = configuration;
        normalized.helperPath.make_preferred();
        const auto localDeadline = std::chrono::steady_clock::now() + request.deadline;
        const auto expires = request.absoluteDeadline
            ? (std::min)(localDeadline, *request.absoluteDeadline)
            : localDeadline;
        auto unavailable = [](const QtClientApiUdpLocalFailure failure = QtClientApiUdpLocalFailure::Deadline,
            const std::uint32_t nativeError = 0U,
            const std::optional<std::uint32_t> helperExitCode = std::nullopt) {
            QtClientApiUdpResponse result; result.localFailure = failure; result.nativeError = nativeError;
            result.helperExitCode = helperExitCode;
            return result;
        };
        auto cancelled = [] {
            QtClientApiUdpResponse result;
            result.error = QtClientApiUdpError::Cancelled;
            return result;
        };
        auto run = [&](const QtClientApiUdpRequest& value, const bool diagnosticsRequest) {
            if (request.stopToken.stop_requested()) return cancelled();
            const auto remaining = remainingBudget(expires);
            if (remaining.count() < 1) return unavailable();
            QtClientApiUdpRequest attempt = value;
            attempt.deadline = remaining;
            attempt.absoluteDeadline = expires;
            WipingBytes input, output;
            if (!encode(attempt, diagnosticsRequest, input.value)) return unavailable(QtClientApiUdpLocalFailure::RequestInvalid);
            if (request.stopToken.stop_requested()) return cancelled();
            QtClientApiUdpLocalFailure failure = QtClientApiUdpLocalFailure::None;
            std::uint32_t nativeError = 0U;
            std::optional<std::uint32_t> helperExitCode;
            switch (execute(normalized, std::move(input.value), expires, request.stopToken, output.value,
                failure, nativeError, helperExitCode)) {
            case ExecuteOutcome::Success:
                break;
            case ExecuteOutcome::Cancelled:
                return cancelled();
            case ExecuteOutcome::Unavailable:
            default:
                return unavailable(failure, nativeError, helperExitCode);
            }
            if (request.stopToken.stop_requested() || deadlineExpired(expires)) {
                return request.stopToken.stop_requested() ? cancelled() : unavailable();
            }
            return decode(output.value, attempt);
        };
        auto response = run(request, true);
        // No older helper schema supports SPKI. Retrying would neither improve
        // availability nor preserve the exact negotiated trust contract.
        if (!response.legacyInvalidRequest || !request.allowLegacySchemaRetry ||
            request.trustMode == ClientApiTrustMode::SpkiSha256) return response;
        const auto now = std::chrono::steady_clock::now();
        if (now >= expires) return response;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(expires - now);
        if (remaining.count() < 1) return response;
        QtClientApiUdpRequest legacy = request;
        legacy.deadline = remaining;
        return run(legacy, false);
#else
        (void)configuration;
        (void)request;
        QtClientApiUdpResponse result; result.localFailure = QtClientApiUdpLocalFailure::UnsupportedPlatform;
        return result;
#endif
    } catch (...) {
        QtClientApiUdpResponse result;
        result.error = QtClientApiUdpError::InvalidResponse;
        return result;
    }
}
} // namespace devour::client
