#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticPhaseLog.h"
#include "diagnostics/DiagnosticLogPathPolicy.h"
#ifdef _WIN32
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsClientUsersPolicy.h"
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <bitset>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <aclapi.h>
#include <sddl.h>
#else
#include "profile/PosixStoragePolicy.h"
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/vfs.h>
#elif defined(__APPLE__)
#include <sys/mount.h>
#endif
#endif

namespace devour::diagnostics {
namespace {
constexpr std::size_t QueueCapacity = 512U;
constexpr std::uint64_t MinimumFileBytes = 4096U;
constexpr std::uint64_t MaximumFileBytes = AgentDiagnosticFileBytes;
#ifdef _WIN32
using SinkClock = std::chrono::steady_clock;
constexpr auto TraceFlushInterval = std::chrono::milliseconds(1500);
constexpr auto RotationRetryInterval = std::chrono::seconds(1);
constexpr std::size_t DeferredDecisionCapacity = 64U;
constexpr DWORD SeriesSharing = FILE_SHARE_READ | FILE_SHARE_DELETE;
#endif
enum class AppendResult { Written, Retry, Failed };
constexpr std::array<std::string_view, 48> EventNames{
    "process_started", "process_stopping", "bootstrap_started", "bootstrap_result",
    "activation_started", "activation_result", "recovery_started", "recovery_result",
    "catalog_refresh_started", "catalog_refresh_result", "profile_refresh_started",
    "profile_refresh_result", "profile_import_started", "profile_import_result",
    "offline_request_result", "refresh_scheduled", "api_request_started", "api_request_result",
    "tunnel_route_selected", "connection_command", "connection_state_changed",
    "agent_command_result", "profile_staged", "session_state_changed", "deadline_expired",
    "protection_release", "cleanup_result", "runtime_failure", "logs_dropped",
    "tunnel_probe", "api_udp_diagnostics", "standby_transition", "memory_budget_exceeded",
    "agent_request_result", "route_switched", "route_switch_decision",
    "agent_call_begin", "agent_call_end", "agent_request_span", "connect_phase",
    "capability_verification", "primary_ready_notification",
    "route_withdrawal", "route_presence", "foreign_route_assessment", "poll_summary", "lan_dns_decision",
    "automatic_stop",
};
constexpr std::array<std::string_view, 142> FieldNames{
    "error", "api_error", "profile_error", "activation_error", "agent_error", "catalog_error",
    "trust_error", "cache_error", "guard_error", "enrollment_state", "connection_state",
    "protection_state", "protocol", "command", "http_status", "duration_milliseconds",
    "manifest_version", "epoch", "retry_attempt", "delay_milliseconds", "route_required",
    "route_available", "configured", "production_runtime", "busy", "ready", "success",
    "count", "operation", "version_major", "version_minor", "version_patch", "local_agent_protocol",
    "credential_store_error", "pending_enrollment_store_error", "initialization_failure", "import_error",
    "adapter_error", "readiness_missing",
    "probe_target", "probe_stage", "probe_binding", "probe_resolver", "system_error",
    "udp_diagnostics_available", "udp_socket_mode", "udp_failure_stage", "udp_sent_datagrams",
    "udp_write_attempts", "udp_write_errors",
    "udp_raw_received_datagrams", "udp_accepted_datagrams", "udp_rejected_peer_datagrams",
    "udp_first_sent_milliseconds", "udp_first_raw_received_milliseconds", "udp_first_accepted_milliseconds",
    "wal_phase", "role_generation", "bootstrap_reason", "identity_reactivation_required",
    "private_bytes", "limit_bytes",
    "protection_error",
    "helper_exit_code",
    "udp_helper_error",
    "user_policy_evaluations",
    "handshake_age_bucket", "peer_rx_delta", "probe_state", "peer_statistics_available",
    "switch_decision", "engine_healthy", "native_authenticated", "hard_failure",
    "tls_failure_flags",
    "stage_profile_failure",
    "request_correlation", "request_correlation_high", "span_phase", "duration_microseconds",
    "elapsed_microseconds", "request_duration_microseconds",
    "native_substep",
    "runtime_slot",
    "cleanup_debt_kind", "cleanup_debt_predicate", "protection_store_error",
    "interface_luid", "interface_index", "route_reason", "address_family", "prefix_length",
    "condition_digest_0", "condition_digest_1", "condition_digest_2", "condition_digest_3", "application_id_bytes",
    "route_assessment", "network_change_flags", "proposed_route_count", "bypass_prefix_count",
    "dns_server_count", "probe_target_count", "owned_interface_luid",
    "route_metric", "owned_prefix_length", "owned_route_metric",
    "listener_process_id", "listener_held_process_id", "listener_held_process_id_after",
    "listener_conditions", "listener_ipv4_rows", "listener_ipv6_rows", "listener_row_count",
    "listener_rows_dropped", "listener_local_port", "listener_local_address_0",
    "listener_local_address_1", "listener_scope_id",
    "listener_native_state", "listener_ipv4_pid_rows", "listener_ipv6_pid_rows",
    "standby_phase", "candidate_fingerprint", "standby_state", "standby_reason",
    "standby_error_code", "session_error", "transport_error",
    "active_manifest_version", "reserve_manifest_version", "staged_manifest_version",
    "from_candidate_fingerprint", "to_candidate_fingerprint", "health_window_milliseconds", "probe_age_milliseconds",
    "lan_dns_reason", "dns_suffix_count",
    "automatic_stop_reason", "last_proof_error", "proof_kind", "tls_intercepted",
};
struct FileSet {
    using Names = std::array<std::string, 4>;
    Names files{
        "diagnostic-current.jsonl", "diagnostic-1.jsonl", "diagnostic-2.jsonl", "diagnostic-3.jsonl",
    };
    std::string lock{".diagnostic.lock"};
    static Names seriesNames(const std::string& prefix)
    {
        Names result;
        result[0] = prefix + "-current.jsonl";
        for (std::size_t index = 1U; index < result.size(); ++index)
            result[index] = prefix + "-" + std::to_string(index) + ".jsonl";
        return result;
    }
    void select(std::size_t slot)
    {
        if (slot == 0U) return; // Preserve legacy agent and first-client names.
        prefix = "diagnostic-client-" + std::to_string(slot);
        lock = "." + prefix + ".lock";
        files = seriesNames(prefix);
    }
    std::string prefix{"diagnostic"};
};
static_assert(EventNames.size() == static_cast<std::size_t>(Event::AutomaticStop) + 1U);
static_assert(FieldNames.size() == static_cast<std::size_t>(Field::TlsIntercepted) + 1U);
thread_local bool diagnosticWriter = false;
std::atomic<bool> loggerDestroyed{false};

std::uint64_t utcMilliseconds() noexcept
{
    const auto value = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return value > 0 ? static_cast<std::uint64_t>(value) : 0U;
}

std::uint64_t monotonicMilliseconds() noexcept
{
    const auto value = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    return value > 0 ? static_cast<std::uint64_t>(value) : 0U;
}

struct Entry {
    Event event{};
    std::uint8_t count{0};
    std::array<Value, MaximumDiagnosticEventFields> fields{};
    std::uint64_t utc{0};
    std::uint64_t monotonic{0};
};

// A poll's nested phases can precede its response. Retain them on this thread
// until its outcome is known. If the buffer fills, emit the entire trace.
struct PhaseBatch {
    struct CapturedPhase {
        Entry entry;
        std::uint64_t generation{};
    };
    std::array<CapturedPhase, 96U> entries;
    std::size_t count{0U};
    bool active{false};
    bool required{false};
};
thread_local PhaseBatch phaseBatch;

struct Cell {
    std::atomic<std::uint64_t> turn{0};
    Entry entry;
};
static_assert(std::atomic<std::uint64_t>::is_always_lock_free,
    "Diagnostic enqueue requires lock-free 64-bit atomics");

#ifdef _WIN32
bool retainsDecision(Event event) noexcept
{
    switch (event) {
    case Event::AutomaticStop:
    case Event::ConnectionCommand:
    case Event::LanDnsDecision:
    case Event::ProtectionRelease:
    case Event::RouteSwitched:
    case Event::RouteSwitchDecision:
    case Event::RouteWithdrawal:
    case Event::StandbyTransition:
        return true;
    default:
        return false;
    }
}

class Handle final {
public:
    explicit Handle(HANDLE value = INVALID_HANDLE_VALUE) noexcept : value_(value) {}
    ~Handle() { reset(); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value_(std::exchange(other.value_, INVALID_HANDLE_VALUE)) {}
    Handle& operator=(Handle&& other) noexcept
    {
        if (this != &other) { reset(); value_ = std::exchange(other.value_, INVALID_HANDLE_VALUE); }
        return *this;
    }
    HANDLE get() const noexcept { return value_; }
    bool valid() const noexcept { return value_ != INVALID_HANDLE_VALUE && value_ != nullptr; }
    void reset() noexcept { if (valid()) CloseHandle(value_); value_ = INVALID_HANDLE_VALUE; }
private:
    HANDLE value_;
};

struct LocalFreeDeleter { void operator()(void* value) const noexcept { if (value) LocalFree(value); } };
using SecurityPointer = std::unique_ptr<void, LocalFreeDeleter>;

class NativeSink final {
    struct Series {
        FileSet::Names names;
        Handle current;
        std::uint64_t maximum{}, size{};
        bool dirty{};
        std::optional<std::size_t> rotationStep;
        SinkClock::time_point retryAt{SinkClock::time_point::max()};
    };
public:
    explicit NativeSink(std::atomic<std::uint64_t>& nativeFlushes) noexcept : nativeFlushes_(nativeFlushes) {}
    bool openDirectory(const Options& options)
    {
        directory_ = options.directory;
        if (GetDriveTypeW(directory_.root_path().c_str()) != DRIVE_FIXED) return false;
        Handle token;
        HANDLE rawToken = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) return false;
        token = Handle(rawToken);
        DWORD bytes = 0U;
        GetTokenInformation(token.get(), TokenUser, nullptr, 0U, &bytes);
        if (bytes == 0U || bytes > 65536U) return false;
        user_.resize(bytes);
        if (!GetTokenInformation(token.get(), TokenUser, user_.data(), bytes, &bytes)) return false;
        sid_ = reinterpret_cast<TOKEN_USER*>(user_.data())->User.Sid;
        if(IsWellKnownSid(sid_,WinLocalSystemSid)){
            privateParent_=devour::agent::holdWindowsProtectedPath(directory_.parent_path(),true);
            if(!privateParent_||!devour::agent::windowsSystemPrivatePath(directory_.parent_path(),true))return false;
        }
        LPWSTR sidText = nullptr;
        if (!ConvertSidToStringSidW(sid_, &sidText)) return false;
        SecurityPointer sidOwner(sidText);
        const std::wstring sddl = L"O:" + std::wstring(sidText) + L"D:P(A;OICI;FA;;;" +
            sidText + L")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        PSECURITY_DESCRIPTOR rawSecurity = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.c_str(), SDDL_REVISION_1, &rawSecurity, nullptr)) return false;
        security_.reset(rawSecurity);
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), security_.get(), FALSE};

        // Pin every ancestor without delete sharing. Ordinary readable system
        // directories are allowed; only the dedicated leaf must be private.
        auto path = directory_.root_path();
        auto holdDirectory = [&](const std::filesystem::path& candidate, bool leaf) {
            Handle handle(CreateFileW(candidate.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (!handle.valid() || !safeHandle(handle.get(), true) || (leaf && !privateAcl(handle.get()))) return false;
            ancestors_.push_back(std::move(handle));
            return true;
        };
        if (!holdDirectory(path, false)) return false;
        for (const auto& component : directory_.relative_path()) {
            path /= component;
            const bool leaf = path == directory_;
            if (leaf && !CreateDirectoryW(path.c_str(), &attributes) && GetLastError() != ERROR_ALREADY_EXISTS) return false;
            if (!holdDirectory(path, leaf)) return false;
        }
        return true;
    }
    bool open(const Options& options)
    {
        if (!openDirectory(options)) return false;
        const auto slots = options.role == Role::Client ? ClientDiagnosticFileSets : 1U;
        for (std::size_t slot = 0U; slot < slots; ++slot) {
            names_.select(slot);
            bool contended = false;
            lock_ = openFile(names_.lock, true, 0U, &contended);
            if (lock_.valid()) break;
            // Only another live owner permits trying a different slot. Unsafe
            // storage/ACL/identity failures must never be bypassed.
            if (!contended) return false;
        }
        if (!lock_.valid()) return false;
        return openSeries(trace_, std::move(names_.files), options.maximumFileBytes) &&
            (options.decisionFileBytes == 0U || openSeries(decisions_,
                FileSet::seriesNames(names_.prefix + "-decisions"), options.decisionFileBytes));
    }
    bool erase(const Options& options)
    {
        if (!openDirectory(options)) return false;
        bool erased = true;
        const auto slots = options.role == Role::Client ? ClientDiagnosticFileSets : 1U;
        for (std::size_t slot = 0U; slot < slots; ++slot) {
            FileSet names;
            names.select(slot);
            const auto lock = openFile(names.lock, true, 0U);
            if (!lock.valid()) { erased = false; continue; }
            for (const auto& series : {names.files, FileSet::seriesNames(names.prefix + "-decisions")}) {
                for (const auto& name : series) {
                    if (!DeleteFileW((directory_ / name).c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND)
                        erased = false;
                }
            }
        }
        return erased;
    }

    AppendResult append(const std::string& line, Event event)
    {
        auto& series = keepsDecision(event) ? decisions_ : trace_;
        if (line.size() > series.maximum) return AppendResult::Failed;
        if (series.rotationStep || series.size + line.size() > series.maximum) {
            const auto result = rotate(series, SinkClock::now());
            if (result != AppendResult::Written) return result;
        }
        DWORD written = 0U;
        if (!WriteFile(series.current.get(), line.data(), static_cast<DWORD>(line.size()), &written, nullptr) ||
            written != line.size()) return AppendResult::Failed;
        series.size += written;
        series.dirty = true;
        if (&series == &decisions_ && !flush(series)) return AppendResult::Failed;
        return AppendResult::Written;
    }

    bool flush() noexcept { return flush(trace_) && flush(decisions_); }
    bool traceDirty() const noexcept { return trace_.dirty; }
    bool keepsDecision(Event event) const noexcept { return decisions_.maximum != 0U && retainsDecision(event); }
    bool decisionRotationBlocked() const noexcept { return decisions_.rotationStep.has_value(); }

    SinkClock::time_point retryAt() const noexcept { return (std::min)(trace_.retryAt, decisions_.retryAt); }

    bool retryRotation(SinkClock::time_point now)
    {
        for (auto* series : {&trace_, &decisions_}) {
            if (series->retryAt <= now && rotate(*series, now) == AppendResult::Failed) return false;
        }
        return true;
    }

private:
    bool flush(Series& series) noexcept
    {
        if (!series.dirty) return true;
        const auto success = FlushFileBuffers(series.current.get()) != FALSE;
        nativeFlushes_.fetch_add(1U, std::memory_order_relaxed);
        if (success) series.dirty = false;
        return success;
    }

    std::shared_ptr<void> privateParent_;
    static bool readSize(HANDLE handle, std::uint64_t& size) noexcept
    {
        LARGE_INTEGER value{};
        if (!GetFileSizeEx(handle, &value) || value.QuadPart < 0) return false;
        size = static_cast<std::uint64_t>(value.QuadPart);
        return true;
    }
    static bool safeHandle(HANDLE handle, bool directory) noexcept
    {
        BY_HANDLE_FILE_INFORMATION info{};
        return GetFileType(handle) == FILE_TYPE_DISK && GetFileInformationByHandle(handle, &info) &&
            (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0U &&
            ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) == directory &&
            (directory || info.nNumberOfLinks == 1U);
    }
    bool privateAcl(HANDLE handle) const noexcept
    {
        PSID owner = nullptr;
        PACL acl = nullptr;
        PSECURITY_DESCRIPTOR raw = nullptr;
        if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &owner, nullptr, &acl, nullptr, &raw) != ERROR_SUCCESS) return false;
        SecurityPointer security(raw);
        if (!owner || !EqualSid(owner, sid_) || !acl || acl->AceCount == 0U) return false;
        SECURITY_DESCRIPTOR_CONTROL control{};
        DWORD revision = 0U;
        if (!GetSecurityDescriptorControl(raw, &control, &revision) ||
            (control & SE_DACL_PROTECTED) == 0U) return false;
        for (DWORD index = 0; index < acl->AceCount; ++index) {
            void* rawAce = nullptr;
            if (!GetAce(acl, index, &rawAce)) return false;
            const auto* header = static_cast<ACE_HEADER*>(rawAce);
            if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
            const auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(rawAce);
            PSID trustee = const_cast<DWORD*>(&ace->SidStart);
            if (!IsValidSid(trustee) || (!EqualSid(trustee, sid_) &&
                !IsWellKnownSid(trustee, WinLocalSystemSid) &&
                !IsWellKnownSid(trustee, WinBuiltinAdministratorsSid))) return false;
        }
        return true;
    }
    Handle openFile(const std::string& name, bool create, DWORD share, bool* contended = nullptr,
        DWORD extraAccess = 0U)
    {
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), security_.get(), FALSE};
        Handle handle(CreateFileW((directory_ / name).c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL | extraAccess,
            share, &attributes, create ? OPEN_ALWAYS : OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!handle.valid()) {
            if (contended) {
                const auto error = GetLastError();
                *contended = error == ERROR_SHARING_VIOLATION ||
                    (extraAccess == DELETE && error == ERROR_ACCESS_DENIED);
            }
            return Handle{};
        }
        LARGE_INTEGER end{};
        if (!handle.valid() || !safeHandle(handle.get(), false) || !privateAcl(handle.get()) ||
            !SetFilePointerEx(handle.get(), end, nullptr, FILE_END)) return Handle{};
        return handle;
    }
    bool validateFile(const std::string& name, std::uint64_t maximum, bool* contended = nullptr)
    {
        const auto path = directory_ / name;
        const auto attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            const auto error = GetLastError();
            // A delete-shared reader can keep an already retired generation
            // delete-pending. Wait for the name to become reusable.
            if (contended) *contended = error == ERROR_ACCESS_DENIED || error == ERROR_SHARING_VIOLATION;
            return error == ERROR_FILE_NOT_FOUND;
        }
        if ((attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0U) return false;
        auto handle = openFile(name, false, SeriesSharing, contended, contended ? DELETE : 0U);
        std::uint64_t size = 0;
        return handle.valid() && readSize(handle.get(), size) && size <= maximum;
    }
    bool openSeries(Series& series, FileSet::Names names, std::uint64_t maximum)
    {
        series.maximum = maximum;
        series.names = std::move(names);
        for (const auto& name : series.names) if (!validateFile(name, series.maximum)) return false;
        series.current = openFile(series.names.front(), true, SeriesSharing);
        return series.current.valid() && readSize(series.current.get(), series.size) && series.size <= series.maximum;
    }
    AppendResult rotate(Series& series, SinkClock::time_point now)
    {
        if (now < series.retryAt && series.retryAt != SinkClock::time_point::max()) return AppendResult::Retry;
        const auto retry = [&] {
            series.retryAt = now + RotationRetryInterval;
            return AppendResult::Retry;
        };
        const auto mutationFailure = [&](DWORD error) {
            return error == ERROR_SHARING_VIOLATION || error == ERROR_LOCK_VIOLATION || error == ERROR_ACCESS_DENIED
                ? retry() : AppendResult::Failed;
        };
        if (!series.rotationStep) {
            if (!flush(series)) return AppendResult::Failed;
            series.current.reset();
            series.rotationStep = series.names.size();
        }
        for (const auto& name : series.names) {
            bool contended = false;
            if (!validateFile(name, series.maximum, &contended))
                return contended ? retry() : AppendResult::Failed;
        }
        auto& step = *series.rotationStep;
        if (step == series.names.size()) {
            if (!DeleteFileW((directory_ / series.names.back()).c_str())) {
                const auto error = GetLastError();
                if (error != ERROR_FILE_NOT_FOUND) return mutationFailure(error);
            }
            --step;
        }
        for (; step > 0U; --step) {
            if (!MoveFileExW((directory_ / series.names[step - 1U]).c_str(),
                    (directory_ / series.names[step]).c_str(), MOVEFILE_WRITE_THROUGH)) {
                const auto error = GetLastError();
                if (error != ERROR_FILE_NOT_FOUND) return mutationFailure(error);
            }
        }
        bool contended = false;
        series.current = openFile(series.names.front(), true, SeriesSharing, &contended);
        if (!series.current.valid()) return contended ? retry() : AppendResult::Failed;
        if (!readSize(series.current.get(), series.size) || series.size != 0U) return AppendResult::Failed;
        series.rotationStep.reset();
        series.retryAt = SinkClock::time_point::max();
        return AppendResult::Written;
    }
    std::atomic<std::uint64_t>& nativeFlushes_;
    std::filesystem::path directory_;
    std::vector<unsigned char> user_;
    PSID sid_{nullptr};
    SecurityPointer security_;
    std::vector<Handle> ancestors_;
    Handle lock_;
    Series trace_, decisions_;
    FileSet names_;
};
#else
class Descriptor final {
public:
    explicit Descriptor(int value = -1) noexcept : value_(value) {}
    ~Descriptor() { reset(); }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    Descriptor(Descriptor&& other) noexcept : value_(std::exchange(other.value_, -1)) {}
    Descriptor& operator=(Descriptor&& other) noexcept
    {
        if (this != &other) { reset(); value_ = std::exchange(other.value_, -1); }
        return *this;
    }
    int get() const noexcept { return value_; }
    bool valid() const noexcept { return value_ >= 0; }
    void reset() noexcept { if (valid()) close(value_); value_ = -1; }
private:
    int value_;
};

profile::storage::posix_policy::NodeMetadata metadata(const struct stat& value) noexcept
{
    using Kind = profile::storage::posix_policy::NodeKind;
    return {S_ISDIR(value.st_mode) ? Kind::Directory : S_ISREG(value.st_mode) ? Kind::RegularFile : Kind::Other,
        static_cast<std::uint64_t>(value.st_uid), static_cast<std::uint32_t>(value.st_mode),
        static_cast<std::uint64_t>(value.st_nlink)};
}

class NativeSink final {
public:
    explicit NativeSink(std::atomic<std::uint64_t>&) noexcept {}
    bool openDirectory(const Options& options)
    {
        namespace policy = profile::storage::posix_policy;
        maximum_ = options.maximumFileBytes;
        Descriptor current(::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (!current.valid()) return false;
        std::size_t index = 0U, count = 0U;
        for (const auto& component : options.directory.relative_path()) { (void)component; ++count; }
        for (const auto& component : options.directory.relative_path()) {
            ++index;
            const auto name = component.native();
            const bool leaf = index == count;
            if (leaf && !localFilesystem(current.get())) return false;
            if (leaf && mkdirat(current.get(), name.c_str(), 0700) != 0 && errno != EEXIST) return false;
            Descriptor next(openat(current.get(), name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            struct stat info{};
            if (!next.valid() || fstat(next.get(), &info) != 0 || (leaf
                    ? !policy::isPrivateDirectory(metadata(info), static_cast<std::uint64_t>(geteuid()))
                    : !policy::isSafeAncestorDirectory(metadata(info)))) return false;
            current = std::move(next);
        }
        directory_ = std::move(current);
        return localFilesystem(directory_.get());
    }
    bool open(const Options& options)
    {
        if (!openDirectory(options)) return false;
        const auto slots = options.role == Role::Client ? ClientDiagnosticFileSets : 1U;
        for (std::size_t slot = 0U; slot < slots; ++slot) {
            names_.select(slot);
            lock_ = openFile(names_.lock, true);
            if (!lock_.valid()) return false;
            if (flock(lock_.get(), LOCK_EX | LOCK_NB) == 0) break;
            const auto error = errno;
            lock_.reset();
            if (error != EWOULDBLOCK && error != EAGAIN) return false;
        }
        if (!lock_.valid()) return false;
        for (const auto& name : names_.files) if (!validateFile(name)) return false;
        current_ = openFile(names_.files[0], true);
        struct stat info{};
        if (!current_.valid() || !privateFile(current_.get(), info)) return false;
        size_ = static_cast<std::uint64_t>(info.st_size);
        return size_ <= maximum_;
    }
    bool erase(const Options& options)
    {
        if (!openDirectory(options)) return false;
        bool erased = true;
        const auto slots = options.role == Role::Client ? ClientDiagnosticFileSets : 1U;
        for (std::size_t slot = 0U; slot < slots; ++slot) {
            FileSet names;
            names.select(slot);
            const auto lock = openFile(names.lock, true);
            if (!lock.valid() || flock(lock.get(), LOCK_EX | LOCK_NB) != 0) { erased = false; continue; }
            for (const auto& name : names.files) {
                if (unlinkat(directory_.get(), name.c_str(), 0) != 0 && errno != ENOENT) erased = false;
            }
        }
        return fsync(directory_.get()) == 0 && erased;
    }
    AppendResult append(const std::string& line, Event)
    {
        struct stat info{};
        if (line.size() > maximum_ || !privateFile(current_.get(), info) ||
            static_cast<std::uint64_t>(info.st_size) != size_) return AppendResult::Failed;
        if (size_ + line.size() > maximum_ && !rotate()) return AppendResult::Failed;
        std::size_t offset = 0U;
        while (offset < line.size()) {
            const auto written = write(current_.get(), line.data() + offset, line.size() - offset);
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) return AppendResult::Failed;
            offset += static_cast<std::size_t>(written);
        }
        size_ += line.size();
        return fsync(current_.get()) == 0 ? AppendResult::Written : AppendResult::Failed;
    }
private:
    static bool localFilesystem(int descriptor) noexcept
    {
#if defined(__linux__)
        struct statfs info{};
        if (fstatfs(descriptor, &info) != 0) return false;
        // Fail closed for network/FUSE/unknown filesystems. The supported
        // private-data locations use these ordinary local filesystems; no
        // DNS/mount probing or remote storage is performed by the logger.
        switch (static_cast<std::uint32_t>(info.f_type)) {
        case 0xEF53U:       // ext2/3/4
        case 0x58465342U:   // XFS
        case 0x9123683EU:   // btrfs
        case 0x01021994U:   // tmpfs (private test/runtime storage)
        case 0x794C7630U:   // overlayfs (container-local writable layer)
        case 0xF2F52010U:   // F2FS (Android private app data)
        case 0x858458F6U:   // ramfs
        case 0x2FC12FC1U:   // ZFS
            return true;
        default:
            return false;
        }
#elif defined(__APPLE__)
        struct statfs info{};
        return fstatfs(descriptor, &info) == 0 && (info.f_flags & MNT_LOCAL) != 0U;
#else
        (void)descriptor;
        return false;
#endif
    }
    static bool privateFile(int descriptor, struct stat& info) noexcept
    {
        return descriptor >= 0 && fstat(descriptor, &info) == 0 && info.st_size >= 0 &&
            profile::storage::posix_policy::isPrivateFile(metadata(info), static_cast<std::uint64_t>(geteuid()));
    }
    Descriptor openFile(const std::string& name, bool create)
    {
        Descriptor result(openat(directory_.get(), name.c_str(),
            O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (create ? O_CREAT : 0), 0600));
        struct stat info{};
        if (!result.valid() || !privateFile(result.get(), info)) return Descriptor{};
        return result;
    }
    bool validateFile(const std::string& name)
    {
        struct stat info{};
        if (fstatat(directory_.get(), name.c_str(), &info, AT_SYMLINK_NOFOLLOW) != 0) return errno == ENOENT;
        return info.st_size >= 0 && static_cast<std::uint64_t>(info.st_size) <= maximum_ &&
            profile::storage::posix_policy::isPrivateFile(metadata(info), static_cast<std::uint64_t>(geteuid()));
    }
    bool rotate()
    {
        for (const auto& name : names_.files) if (!validateFile(name)) return false;
        current_.reset();
        if (unlinkat(directory_.get(), names_.files[3].c_str(), 0) != 0 && errno != ENOENT) return false;
        for (std::size_t index = 3U; index > 0U; --index) {
            if (renameat(directory_.get(), names_.files[index - 1U].c_str(), directory_.get(), names_.files[index].c_str()) != 0 &&
                errno != ENOENT) return false;
        }
        current_ = openFile(names_.files[0], true);
        size_ = 0U;
        return current_.valid() && fsync(directory_.get()) == 0;
    }
    Descriptor directory_, lock_, current_;
    FileSet names_;
    std::uint64_t maximum_{0}, size_{0};
};
#endif

void appendNumber(std::string& output, std::uint64_t number)
{
    std::array<char, 32> buffer{};
    const auto result = std::to_chars(buffer.data(), buffer.data() + buffer.size(), number);
    output.append(buffer.data(), result.ptr);
}

class Logger final {
public:
    ~Logger() { loggerDestroyed.store(true); stop(); }
    bool start(const Options& options) noexcept
    {
        std::unique_lock lifecycle(lifecycle_, std::defer_lock);
        try {
            lifecycle.lock();
            if (worker_.joinable()) return false;
            failed_.store(false);
            dropped_.store(0U);
            nativeFlushes_.store(0U);
#ifdef _WIN32
            if (!writerEvent_.valid()) { failed_.store(true); return false; }
            firstFlushRequest_ = flushRequests_.load();
            lastUnwritten_.store(0U);
#endif
            if ((options.role != Role::Client && options.role != Role::Agent) ||
                options.maximumFileBytes < MinimumFileBytes || options.maximumFileBytes > MaximumFileBytes ||
#ifdef _WIN32
                (options.decisionFileBytes != 0U &&
                    (options.decisionFileBytes < MinimumFileBytes || options.decisionFileBytes > MaximumFileBytes)) ||
#else
                options.decisionFileBytes != 0U ||
#endif
                !path_policy::safeDirectorySyntax(options.directory)) { failed_.store(true); return false; }
            auto sink = std::make_unique<NativeSink>(nativeFlushes_);
            if (!sink->open(options)) { failed_.store(true); return false; }
            {
                enqueue_.store(0U);
                dequeue_.store(0U);
                flushed_.store(0U);
                for (std::size_t index = 0; index < queue_.size(); ++index) queue_[index].turn.store(index);
                stopping_.store(false);
                role_ = options.role;
                sequence_ = reportedDropped_ = 0U;
#ifdef _WIN32
                process_ = GetCurrentProcessId();
#else
                process_ = static_cast<std::uint64_t>(getpid());
#endif
                // A process ID plus this process-local increasing run ID separates
                // process restarts/runs without collecting any machine identity.
                run_ = (std::max)(utcMilliseconds(), run_ + 1U);
                {
                    const std::lock_guard recent(recentMutex_);
                    recentBegin_ = recentCount_ = 0U;
                    recentGeneration_ = run_;
                    recentRole_ = role_;
                }
                sink_ = std::move(sink);
            }
            worker_ = std::thread([this] { consume(); });
            active_.store(true, std::memory_order_release);
            publishedGeneration_.store(++generation_);
            return true;
        } catch (...) {
            // Keep lifecycle ownership through exception cleanup: another
            // start/stop must never observe or destroy a half-created sink.
            if (lifecycle.owns_lock()) {
                active_.store(false, std::memory_order_release);
                publishedGeneration_.store(0U);
                sink_.reset();
            }
            failed_.store(true);
            return false;
        }
    }
    void stop() noexcept
    {
        try {
            std::lock_guard lifecycle(lifecycle_);
            active_.store(false, std::memory_order_release);
            publishedGeneration_.store(0U);
            if (worker_.joinable()) {
                stopping_.store(true, std::memory_order_release);
                wakeWriter();
                worker_.join();
            }
            sink_.reset();
        } catch (...) { failed_.store(true); }
    }
    [[nodiscard]] std::uint64_t recordingGeneration() const noexcept
    {
        return publishedGeneration_.load();
    }
    void record(Event event, std::span<const Value> values, std::uint64_t generation,
        std::uint64_t utc, std::uint64_t monotonic) noexcept
    {
        if (generation == 0U) return;
        // The object and cells have static lifetime. A stale caller may arrive
        // after stop/restart, but it cannot touch a new run's cells. Stop waits
        // for all admitted producers before destroying the sink or resetting
        // the ring. No shared_ptr allocation or hidden locking is involved.
        producers_.fetch_add(1U);
        struct ProducerExit {
            Logger& logger;
            ~ProducerExit() {
                logger.producers_.fetch_sub(1U);
                logger.wakeWriter();
            }
        } producerExit{*this};
        if (generation != publishedGeneration_.load()) return;
        if (eventName(event).empty() || values.size() > MaximumDiagnosticEventFields) { drop(); return; }
        std::bitset<FieldNames.size()> seen;
        for (const auto& value : values) {
            if (fieldName(value.field).empty()) { drop(); return; }
            const auto index = static_cast<std::size_t>(value.field);
            if (seen.test(index)) { drop(); return; }
            seen.set(index);
        }
        auto position = enqueue_.load(std::memory_order_relaxed);
        // Bounded MPSC reservation: the worker never contends for this CAS.
        // Busy producer contention is bounded too, not an unbounded spin loop.
        for (unsigned attempt = 0U; attempt < 16U; ++attempt) {
            auto& cell = queue_[position % QueueCapacity];
            const auto turn = cell.turn.load(std::memory_order_acquire);
            if (turn < position) { drop(); return; }
            if (turn != position) { position = enqueue_.load(std::memory_order_relaxed); continue; }
            if (!enqueue_.compare_exchange_weak(position, position + 1U, std::memory_order_relaxed)) continue;
            auto& entry = cell.entry;
            entry.event = event;
            entry.count = static_cast<std::uint8_t>(values.size());
            std::size_t index = 0;
            for (const auto& value : values) entry.fields[index++] = value;
            entry.utc = utc;
            entry.monotonic = monotonic;
            cell.turn.store(position + 1U, std::memory_order_release);
            return;
        }
        drop();
    }
    Status status() const noexcept { return {active_.load(), failed_.load(), dropped_.load(), nativeFlushes_.load()}; }
    RecentLogPage readRecent(const RecentLogCursor cursor, const std::size_t maximum) const noexcept
    {
        RecentLogPage result;
        result.sink = status();
        if (maximum == 0U || maximum > MaximumRecentLogPage || (cursor.generation == 0U && cursor.sequence != 0U)) {
            result.invalidCursor = true; return result;
        }
        try {
            const std::lock_guard lock(recentMutex_);
            result.role = recentRole_; result.generation = recentGeneration_;
            result.available = recentGeneration_ != 0U && (result.sink.active || recentCount_ != 0U);
            auto after = cursor.sequence;
            if (cursor.generation != 0U && cursor.generation != recentGeneration_) {
                result.gap = true; after = 0U;
            }
            if (recentCount_ == 0U) {
                if (after != 0U) result.invalidCursor = true;
                return result;
            }
            const auto oldest = recent_[recentBegin_].sequence;
            const auto latest = recent_[(recentBegin_ + recentCount_ - 1U) % RecentLogCapacity].sequence;
            if (after > latest) { result.invalidCursor = true; return result; }
            if (after != 0U && after < oldest - 1U) result.gap = true;
            result.nextSequence = after;
            result.events.reserve((std::min)(maximum, recentCount_));
            for (std::size_t index = 0U; index < recentCount_ && result.events.size() < maximum; ++index) {
                const auto& event = recent_[(recentBegin_ + index) % RecentLogCapacity];
                if (event.sequence <= after) continue;
                result.events.push_back(event); result.nextSequence = event.sequence;
            }
        } catch (...) { result.available = false; result.events.clear(); }
        return result;
    }
    bool flushForCrash() noexcept
    {
        if (diagnosticWriter) return false;
        const auto generation = publishedGeneration_.load();
        if (generation == 0U) return false;
        const auto target = enqueue_.load();
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
#ifdef _WIN32
        const auto persisted = flushed_.load(std::memory_order_acquire);
        if (persisted < target) {
            flushRequests_.fetch_add(1U);
            wakeWriter();
        }
#endif
        while (flushed_.load(std::memory_order_acquire) < target) {
            if (publishedGeneration_.load() != generation || failed_.load() ||
                std::chrono::steady_clock::now() >= deadline) return false;
            std::this_thread::yield();
        }
#ifdef _WIN32
        if (lastUnwritten_.load() > persisted) return false;
#endif
        return publishedGeneration_.load() == generation && !failed_.load();
    }
private:
    void wakeWriter() noexcept {
#ifdef _WIN32
        SetEvent(writerEvent_.get());
#else
        wakeGeneration_.fetch_add(1U, std::memory_order_release);
        wakeGeneration_.notify_one();
#endif
    }
    void drop() noexcept { dropped_.fetch_add(1U, std::memory_order_relaxed); wakeWriter(); }
    AppendResult writeEntry(const Entry& entry)
    {
        std::string line;
        line.reserve(1536U);
        line = "{\"schema\":1,\"role\":\"";
        line += role_ == Role::Client ? "client" : "agent";
        line += "\",\"pid\":"; appendNumber(line, process_);
        line += ",\"run_id\":"; appendNumber(line, run_);
        line += ",\"utc_ms\":"; appendNumber(line, entry.utc);
        line += ",\"monotonic_ms\":"; appendNumber(line, entry.monotonic);
        line += ",\"sequence\":"; appendNumber(line, ++sequence_);
        line += ",\"event\":\""; line += eventName(entry.event);
        line += "\",\"fields\":{";
        for (std::size_t index = 0U; index < entry.count; ++index) {
            if (index > 0U) line += ',';
            line += '"'; line += fieldName(entry.fields[index].field); line += "\":";
            appendNumber(line, entry.fields[index].value);
        }
        line += "}}\n";
        const auto result = sink_->append(line, entry.event);
        if (result != AppendResult::Written) { --sequence_; return result; }
        // Observation failure never changes the existing sink/VPN result.
        try {
            const std::lock_guard lock(recentMutex_);
            const auto destination = (recentBegin_ + recentCount_) % RecentLogCapacity;
            auto& saved = recent_[destination];
            saved.event = entry.event; saved.count = entry.count; saved.fields = entry.fields;
            saved.utcMilliseconds = entry.utc; saved.monotonicMilliseconds = entry.monotonic;
            saved.sequence = sequence_;
            if (recentCount_ < RecentLogCapacity) ++recentCount_;
            else recentBegin_ = (recentBegin_ + 1U) % RecentLogCapacity;
        } catch (...) {}
        return AppendResult::Written;
    }
    AppendResult writeDropMarker()
    {
        const auto total = dropped_.load();
        if (total == reportedDropped_) return AppendResult::Written;
        Entry marker;
        marker.event = Event::LogsDropped;
        marker.count = 1U;
        marker.fields[0] = {Field::Count, total - reportedDropped_};
        marker.utc = utcMilliseconds();
        marker.monotonic = monotonicMilliseconds();
        const auto result = writeEntry(marker);
        if (result == AppendResult::Written) reportedDropped_ = total;
        return result;
    }
    void consume() noexcept
    {
        diagnosticWriter = true;
        struct WriterExit { ~WriterExit() { diagnosticWriter = false; } } writerExit;
#ifdef _WIN32
        struct DeferredDecision {
            Entry entry;
            std::uint64_t position;
        };
        // Allocate only if another handle actually obstructs decision rotation.
        std::optional<std::deque<DeferredDecision>> pending;
        const auto pendingCount = [&] { return pending ? pending->size() : 0U; };
#endif
        const auto fail = [&](bool lostEntry) {
#ifdef _WIN32
            dropped_.fetch_add(pendingCount());
#endif
            writerFailed(lostEntry);
        };
        try {
#ifdef _WIN32
            auto flushAt = SinkClock::time_point::max();
            auto seenFlushRequest = firstFlushRequest_;
            std::uint64_t flushTarget = 0U;
#endif
            for (;;) {
#ifndef _WIN32
                const auto observedWake = wakeGeneration_.load(std::memory_order_acquire);
#endif
                Entry entry;
                bool hasEntry = false;
                const auto position = dequeue_.load(std::memory_order_relaxed);
                auto& cell = queue_[position % QueueCapacity];
                if (cell.turn.load(std::memory_order_acquire) == position + 1U) {
                    entry = cell.entry;
                    cell.turn.store(position + QueueCapacity, std::memory_order_release);
                    dequeue_.store(position + 1U, std::memory_order_relaxed);
                    hasEntry = true;
                }
                if (hasEntry) {
#ifdef _WIN32
                    const bool decision = sink_->keepsDecision(entry.event);
                    const auto result = decision && pendingCount() != 0U ? AppendResult::Retry : writeEntry(entry);
                    if (result == AppendResult::Retry) {
                        if (decision && pendingCount() < DeferredDecisionCapacity) {
                            if (!pending) pending.emplace();
                            pending->push_back({entry, position});
                        } else {
                            dropped_.fetch_add(1U);
                            lastUnwritten_.store(position + 1U);
                        }
                    }
#else
                    const auto result = writeEntry(entry);
#endif
                    if (result == AppendResult::Failed) { fail(true); return; }
                }
                const bool drained = stopping_.load(std::memory_order_acquire) && producers_.load() == 0U &&
                    dequeue_.load() == enqueue_.load();
#ifndef _WIN32
                if (hasEntry) flushed_.store(position + 1U, std::memory_order_release);
#else
                const auto now = SinkClock::now();
                if (!sink_->retryRotation(now)) { fail(false); return; }
                while (pendingCount() != 0U && !sink_->decisionRotationBlocked()) {
                    const auto result = writeEntry(pending->front().entry);
                    if (result == AppendResult::Failed) { fail(false); return; }
                    if (result == AppendResult::Retry) break;
                    pending->pop_front();
                }
                if (drained && pendingCount() != 0U) {
                    // Closing a logger must remain bounded even if a reader
                    // never relinquishes the file. Report the unwritten tail.
                    dropped_.fetch_add(pendingCount());
                    lastUnwritten_.store((std::max)(lastUnwritten_.load(), pending->back().position + 1U));
                    pending->clear();
                }
#endif
                const auto marker = writeDropMarker();
                if (marker == AppendResult::Failed) { fail(false); return; }
#ifdef _WIN32
                if (!sink_->traceDirty()) flushAt = SinkClock::time_point::max();
                else if (flushAt == SinkClock::time_point::max()) flushAt = now + TraceFlushInterval;
                const auto request = flushRequests_.load();
                const bool newFlushRequest = request != seenFlushRequest;
                if (newFlushRequest) {
                    seenFlushRequest = request;
                    flushTarget = enqueue_.load();
                }
                const auto written = pendingCount() == 0U ? dequeue_.load() : pending->front().position;
                if (drained || newFlushRequest || now >= flushAt ||
                    (flushTarget > flushed_.load() && written >= flushTarget)) {
                    if (!sink_->flush()) { fail(false); return; }
                    flushed_.store(written, std::memory_order_release);
                    flushAt = SinkClock::time_point::max();
                }
                if (drained) return;
                if (!hasEntry) {
                    const auto wakeAt = (std::min)(flushAt, sink_->retryAt());
                    const auto wait = wakeAt == SinkClock::time_point::max() ? INFINITE :
                        static_cast<DWORD>((std::max)(std::chrono::milliseconds(0),
                            std::chrono::ceil<std::chrono::milliseconds>(wakeAt - SinkClock::now())).count());
                    if (WaitForSingleObject(writerEvent_.get(), wait) == WAIT_FAILED) {
                        fail(false); return;
                    }
                }
#else
                if (!hasEntry) {
                    if (drained && dropped_.load() == reportedDropped_) return;
                    // No periodic idle wakeup. The generation changes before
                    // each notification, so publication/stop cannot be lost
                    // between observing the empty queue and going to sleep.
                    wakeGeneration_.wait(observedWake, std::memory_order_acquire);
                }
#endif
            }
        } catch (...) { fail(true); }
    }
    void writerFailed(bool lostEntry) noexcept
    {
        active_.store(false, std::memory_order_release);
        publishedGeneration_.store(0U);
        failed_.store(true);
        // Producers already admitted may still publish. Wait only on this
        // worker, never on the VPN caller; preserve every lost reservation in
        // the status counter before stop releases ownership.
        while (producers_.load() != 0U) std::this_thread::yield();
        dropped_.fetch_add(enqueue_.load() - dequeue_.load() + (lostEntry ? 1U : 0U));
    }
    std::mutex lifecycle_;
    mutable std::mutex recentMutex_;
    std::array<RecentLogEntry, RecentLogCapacity> recent_{};
    std::size_t recentBegin_{}, recentCount_{};
    std::uint64_t recentGeneration_{};
    Role recentRole_{Role::Client};
#ifdef _WIN32
    const Handle writerEvent_{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
    std::atomic<std::uint64_t> flushRequests_{0U}, lastUnwritten_{0U};
    std::uint64_t firstFlushRequest_{0U};
#else
    std::atomic<std::uint64_t> wakeGeneration_{0U};
#endif
    std::array<Cell, QueueCapacity> queue_{};
    std::atomic<std::uint64_t> enqueue_{0}, dequeue_{0}, flushed_{0}, producers_{0}, publishedGeneration_{0};
    std::uint64_t generation_{0};
    std::atomic<bool> stopping_{false};
    std::atomic<bool> active_{false}, failed_{false};
    std::atomic<std::uint64_t> dropped_{0}, nativeFlushes_{0U};
    std::thread worker_;
    std::unique_ptr<NativeSink> sink_;
    Role role_{Role::Client};
    std::uint64_t process_{0}, run_{0}, sequence_{0}, reportedDropped_{0};
};

Logger& logger() noexcept { static Logger value; return value; }
} // namespace

std::string_view eventName(Event event) noexcept
{
    const auto index = static_cast<std::size_t>(event);
    return index < EventNames.size() ? EventNames[index] : std::string_view{};
}
std::string_view fieldName(Field field) noexcept
{
    const auto index = static_cast<std::size_t>(field);
    return index < FieldNames.size() ? FieldNames[index] : std::string_view{};
}
bool start(const Options& options) noexcept { return logger().start(options); }
void stop() noexcept { logger().stop(); }
bool erase(const Options& options) noexcept
{
    try {
        if (!path_policy::safeDirectorySyntax(options.directory)) return false;
        std::error_code error;
        if (!std::filesystem::exists(options.directory, error)) return !error;
        std::atomic<std::uint64_t> flushes{0U};
        return NativeSink(flushes).erase(options);
    } catch (...) { return false; }
}
namespace {

void publishPhaseBatch(const bool timings = true) noexcept
{
    if (!loggerDestroyed.load()) {
        for (std::size_t i = 0U; i < phaseBatch.count; ++i) {
            const auto& phase = phaseBatch.entries[i];
            const auto& entry = phase.entry;
            if (!timings && std::ranges::any_of(std::span(entry.fields).first(entry.count),
                    [](const Value& value) { return value.field == Field::SpanPhase; })) continue;
            logger().record(entry.event, std::span(entry.fields).first(entry.count),
                phase.generation, entry.utc, entry.monotonic);
        }
    }
    phaseBatch.count = 0U;
}

} // namespace

DiagnosticPhaseBatch::DiagnosticPhaseBatch() noexcept
    : ownsCapture_(!phaseBatch.active)
{
    if (ownsCapture_) {
        phaseBatch.required = false;
        phaseBatch.active = true;
    }
}

bool DiagnosticPhaseBatch::required() const noexcept
{
    return ownsCapture_ && phaseBatch.required;
}

DiagnosticPhaseBatch::~DiagnosticPhaseBatch()
{
    if (!ownsCapture_) return;
    phaseBatch.active = false;
    if (keep_ || required()) publishPhaseBatch();
    else if (keepEvents_) publishPhaseBatch(false);
    else phaseBatch.count = 0U;
}

void record(Event event, std::initializer_list<Value> values) noexcept
{
    if (loggerDestroyed.load()) return;
    auto& output = logger();
    const auto generation = output.recordingGeneration();
    if (generation == 0U) return;
    const auto utc = utcMilliseconds();
    const auto monotonic = monotonicMilliseconds();
    if (phaseBatch.active && (event == Event::ConnectPhase || event == Event::AgentRequestSpan)) {
        if (phaseBatch.count < phaseBatch.entries.size() && values.size() <= MaximumDiagnosticEventFields) {
            auto& phase = phaseBatch.entries[phaseBatch.count++];
            phase.generation = generation;
            auto& entry = phase.entry;
            entry.event = event;
            entry.count = static_cast<std::uint8_t>(values.size());
            std::copy(values.begin(), values.end(), entry.fields.begin());
            entry.utc = utc;
            entry.monotonic = monotonic;
            return;
        }
        phaseBatch.active = false;
        phaseBatch.required = true;
        publishPhaseBatch();
    }
    if (phaseBatch.active && (event == Event::RuntimeFailure || event == Event::CleanupResult ||
        event == Event::ProtectionRelease || event == Event::RouteWithdrawal ||
        event == Event::SessionStateChanged || event == Event::ConnectionStateChanged))
        phaseBatch.required = true;
    output.record(event, values, generation, utc, monotonic);
}
bool flushForCrash() noexcept { return !loggerDestroyed.load() && logger().flushForCrash(); }
Status status() noexcept { return logger().status(); }
RecentLogPage readRecent(RecentLogCursor cursor, std::size_t maximum) noexcept
{ return logger().readRecent(cursor, maximum); }

} // namespace devour::diagnostics
