#pragma once

#include <cstddef>
#include <cstdint>
#include <array>
#include <filesystem>
#include <initializer_list>
#include <string_view>
#include <vector>

namespace devour::diagnostics {

// Only fixed event/field names and numeric public state cross this boundary.
// There is intentionally no free-text, URL, credential, payload or exception API.
enum class Role : std::uint8_t { Client, Agent };
enum class Event : std::uint8_t {
    ProcessStarted, ProcessStopping, BootstrapStarted, BootstrapResult,
    ActivationStarted, ActivationResult, RecoveryStarted, RecoveryResult,
    CatalogRefreshStarted, CatalogRefreshResult, ProfileRefreshStarted,
    ProfileRefreshResult, ProfileImportStarted, ProfileImportResult,
    OfflineRequestResult, RefreshScheduled, ApiRequestStarted, ApiRequestResult,
    TunnelRouteSelected, ConnectionCommand, ConnectionStateChanged,
    AgentCommandResult, ProfileStaged, SessionStateChanged, DeadlineExpired,
    ProtectionRelease, CleanupResult, RuntimeFailure, LogsDropped,
    // One stage of the tunnel's diagnostic DNS/egress check (logged when its
    // outcome changes; it never decides the connection state).
    TunnelProbe,
    // HTTP/3 client API helper socket counters for the same operation ordinal.
    ApiUdpDiagnostics,
    // Durable standby transition phase and elapsed time, without identifiers.
    StandbyTransition,
    MemoryBudgetExceeded,
    // One authenticated local IPC, including failures; codes and counts only.
    AgentRequestResult,
    // An automatic switch to another route: its trigger and the new protocol.
    RouteSwitched,
    // A promotion/cold-switch attempt or an explicit decision to retain it.
    RouteSwitchDecision,
    AgentCallBegin, AgentCallEnd, AgentRequestSpan, ConnectPhase,
    CapabilityVerification, PrimaryReadyNotification,
    // Default-route mutation and active-session route proof. Numeric adapter
    // identity/generation and fixed reasons only; no addresses or policy data.
    RouteWithdrawal, RoutePresence,
    // Preflight/environment classifier input shape and numeric verdict.
    // Never adapter names, destination addresses or route contents.
    ForeignRouteAssessment,
};
enum class Field : std::uint8_t {
    Error, ApiError, ProfileError, ActivationError, AgentError, CatalogError,
    TrustError, CacheError, GuardError, EnrollmentState, ConnectionState,
    ProtectionState, Protocol, Command, HttpStatus, DurationMilliseconds,
    ManifestVersion, Epoch, RetryAttempt, DelayMilliseconds, RouteRequired,
    RouteAvailable, Configured, ProductionRuntime, Busy, Ready, Success,
    Count, Operation, VersionMajor, VersionMinor, VersionPatch, LocalAgentProtocol,
    CredentialStoreError, PendingEnrollmentStoreError, InitializationFailure, ImportError,
    AdapterError,
    // Bitmask of the connect readiness checks that had not passed when the
    // connect deadline ended an attempt (see WindowsWireGuardSession).
    ReadinessMissing,
    // Tunnel probe detail (TunnelProbe): which configured check endpoint and
    // stage (1 DNS A, 2 DNS AAAA, 3 HTTPS, 4 bound DNS proof), the binding of
    // the connection that answered (WindowsTunnelProbeBinding + 1), the proof
    // resolver's position, and the raw Win32/WinHTTP/WSA/DNS error code.
    ProbeTarget, ProbeStage, ProbeBinding, ProbeResolver, SystemError,
    // HTTP/3 client API helper socket diagnostics. These are numeric only and
    // never include origin, endpoint, address, payload or native error text.
    UdpDiagnosticsAvailable, UdpSocketMode, UdpFailureStage, UdpSentDatagrams,
    UdpWriteAttempts, UdpWriteErrors,
    UdpRawReceivedDatagrams, UdpAcceptedDatagrams, UdpRejectedPeerDatagrams,
    UdpFirstSentMilliseconds, UdpFirstRawReceivedMilliseconds, UdpFirstAcceptedMilliseconds,
    WalPhase, RoleGeneration, BootstrapReason, IdentityReactivationRequired,
    PrivateBytes, LimitBytes,
    ProtectionError,
    // Raw exit code of the owned HTTP/3 helper, separate from the Win32 error.
    HelperExitCode,
    UdpHelperError,
    UserPolicyEvaluations,
    HandshakeAgeBucket, PeerRxDelta, ProbeState, PeerStatisticsAvailable,
    SwitchDecision, EngineHealthy, NativeAuthenticated, HardFailure,
    // Why a tunnel probe HTTPS check got ERROR_WINHTTP_SECURE_FAILURE
    // (WindowsTunnelProbeHttpsVerdict::secureFailureFlags).
    TlsFailureFlags,
    // Fixed StageProfile rejection cause, without request data.
    StageProfileFailure,
    // Numeric halves of the random IPC UUID; never profile/owner identifiers.
    RequestCorrelation, RequestCorrelationHigh,
    SpanPhase, DurationMicroseconds, ElapsedMicroseconds, RequestDurationMicroseconds,
    // Stable managed AWG native/policy substep; SystemError carries the raw
    // native status, or zero when no native API failed.
    NativeSubstep,
    // Fixed userspace runtime slot: 1 primary, 2 reserve, 0 unavailable.
    // Protocol and Epoch identify the engine and its slot generation.
    RuntimeSlot,
    // Fixed cleanup-debt classification and the exact failed admission
    // predicate; never owner identity, request data or native error text.
    CleanupDebtKind, CleanupDebtPredicate, ProtectionStoreError,
    InterfaceLuid, InterfaceIndex, RouteReason, AddressFamily, PrefixLength,
    // Ordered WFP condition SHA-256, as four little-endian numeric words.
    // No application paths, addresses or opaque app-id bytes are logged.
    ConditionDigest0, ConditionDigest1, ConditionDigest2, ConditionDigest3, ApplicationIdBytes,
    RouteAssessment, NetworkChangeFlags, ProposedRouteCount, BypassPrefixCount,
    DnsServerCount, ProbeTargetCount, OwnedInterfaceLuid,
    // One fixed public route-control witness, with effective (route + IP
    // interface) costs. Ready indicates whether the active own route exists.
    RouteMetric, OwnedPrefixLength, OwnedRouteMetric,
    // Bounded local endpoints from listener-only tables owned by the held Hy2
    // PID, retaining raw states independently of the strict LISTEN counts.
    // Never remote endpoints, user/profile identifiers, paths or credentials.
    // Address0/1 are the first/last eight address bytes interpreted big endian;
    // IPv4 uses its four bytes in the low 32 bits of Address0, Address1 is zero.
    ListenerProcessId, ListenerHeldProcessId, ListenerHeldProcessIdAfter,
    ListenerConditions, ListenerIpv4Rows, ListenerIpv6Rows, ListenerRowCount,
    ListenerRowsDropped, ListenerLocalPort, ListenerLocalAddress0,
    ListenerLocalAddress1, ListenerScopeId,
    // Raw PID-owned TCP rows are independent of the established LISTEN
    // predicate. Keep the native state visible, including unknown values.
    ListenerNativeState, ListenerIpv4PidRows, ListenerIpv6PidRows,
};
struct Value {
    Field field;
    std::uint64_t value;
};
// Four files retain at least three complete generations. At the supplied busy
// trace rate (~2 MiB / 90 seconds), 96 MiB of complete agent history exceeds
// one hour. Keep client defaults small and preserve every safety marker.
inline constexpr std::uint64_t AgentDiagnosticFileBytes = 32U * 1024U * 1024U;
// Reusable client slots avoid unbounded PID-named history across restarts.
// Each slot keeps current + three generations: 8 MiB per slot and 32 MiB
// across all four client slots at defaults.
inline constexpr std::size_t ClientDiagnosticFileSets = 4U;
struct Options {
    std::filesystem::path directory;
    Role role{Role::Client};
    std::uint64_t maximumFileBytes{2U * 1024U * 1024U};
};
struct Status {
    bool active{false};
    bool writeFailed{false};
    std::uint64_t dropped{0};
};

// Observation of successful writes only. The fixed ring belongs to this
// process, never discovers files or imports text. The producer path is intact:
// only the already asynchronous sink writer takes the observation mutex.
inline constexpr std::size_t RecentLogCapacity = 512U;
inline constexpr std::size_t MaximumRecentLogPage = 128U;
struct RecentLogCursor { std::uint64_t generation{}, sequence{}; };
struct RecentLogEntry {
    Event event{};
    std::array<Value, 16U> fields{};
    std::size_t count{};
    std::uint64_t utcMilliseconds{}, monotonicMilliseconds{}, sequence{};
};
struct RecentLogPage {
    Role role{Role::Client};
    Status sink;
    std::uint64_t generation{}, nextSequence{};
    bool available{}, gap{}, invalidCursor{};
    std::vector<RecentLogEntry> events;
};
[[nodiscard]] RecentLogPage readRecent(RecentLogCursor cursor = {},
    std::size_t maximum = MaximumRecentLogPage) noexcept;

// Starts a private, local, bounded rotating JSONL sink. Clients lease one of
// four independent file sets; the agent retains its single legacy set. All
// JSONL names match diagnostic-*.jsonl. Occupied slots, unsafe paths or storage
// failure disable diagnostics, never VPN safety enforcement.
[[nodiscard]] bool start(const Options& options) noexcept;
void stop() noexcept;
// Fixed-capacity enqueue only: no filesystem I/O, waiting for disk, or blocking
// lock acquisition on the caller (including expiry/cleanup threads).
void record(Event event, std::initializer_list<Value> values = {}) noexcept;
// Best effort only: wait at most 200 ms for the writer to flush admitted
// entries. Never acquires logger locks or joins a possibly faulting worker.
[[nodiscard]] bool flushForCrash() noexcept;
[[nodiscard]] Status status() noexcept;
[[nodiscard]] std::string_view eventName(Event event) noexcept;
[[nodiscard]] std::string_view fieldName(Field field) noexcept;

} // namespace devour::diagnostics
