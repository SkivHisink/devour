#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticLogSwitch.h"
#include "diagnostics/DiagnosticPhaseLog.h"
#include "diagnostics/DiagnosticSpan.h"
#include "diagnostics/DiagnosticLogPathPolicy.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <iterator>
#include <limits>
#include <locale>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <aclapi.h>
#include <sddl.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {
using namespace devour::diagnostics;
using Json = nlohmann::json;
using namespace std::chrono_literals;
std::filesystem::path testExecutable;

void expect(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

struct Fixture final {
    std::filesystem::path parent;
    std::filesystem::path directory;
    Fixture()
    {
        stop();
        static std::atomic<std::uint64_t> sequence{0};
#ifdef _WIN32
        const auto process = GetCurrentProcessId();
#else
        const auto process = getpid();
#endif
        const auto name = "devour-diagnostics-tests-" + std::to_string(process) + "-" +
            std::to_string(sequence.fetch_add(1U)) + "-" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        const auto temporary = std::filesystem::canonical(std::filesystem::temp_directory_path());
#ifdef _WIN32
        // The product accepts every fixed drive letter. This test environment
        // independently forbids writes to W:, including redirected TEMP.
        const auto root = temporary.root_name().native();
        expect(root.size() == 2U && root[1] == L':' && root[0] != L'W' && root[0] != L'w',
            "test TEMP must resolve to an ordinary local drive other than read-only W");
#endif
        parent = temporary / name;
        expect(std::filesystem::create_directory(parent), "temporary parent creation failed");
        directory = parent / "diagnostics";
    }
    ~Fixture()
    {
        stop();
        std::error_code ignored;
        // Only this fixture's newly created, fully resolved temp subtree.
        std::filesystem::remove_all(parent, ignored);
    }
    void begin(Role role = Role::Client, std::uint64_t bytes = 2U * 1024U * 1024U) const
    {
        expect(start({directory, role, bytes}), "private test sink did not start");
    }
};

std::string read(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    expect(static_cast<bool>(input), "log file could not be read");
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

std::vector<Json> records(const std::filesystem::path& directory)
{
    std::vector<Json> result;
    for (const auto& entry : std::filesystem::directory_iterator(directory)) {
        if (entry.path().extension() != ".jsonl") continue;
        std::ifstream input(entry.path(), std::ios::binary);
        std::string line;
        while (std::getline(input, line)) {
            expect(!line.empty() && line.size() < 4096U, "empty or unbounded JSONL record");
            result.push_back(Json::parse(line));
        }
    }
    std::sort(result.begin(), result.end(), [](const Json& left, const Json& right) {
        return std::pair{left.at("run_id").get<std::uint64_t>(), left.at("sequence").get<std::uint64_t>()} <
            std::pair{right.at("run_id").get<std::uint64_t>(), right.at("sequence").get<std::uint64_t>()};
    });
    return result;
}

void validate(const Json& value)
{
    const std::set<std::string> expectedKeys{
        "schema", "role", "pid", "run_id", "utc_ms", "monotonic_ms", "sequence", "event", "fields",
    };
    std::set<std::string> keys;
    for (const auto& [key, item] : value.items()) { (void)item; keys.insert(key); }
    expect(keys == expectedKeys, "unexpected schema keys or free-text channel");
    expect(value.at("schema") == 1, "wrong schema version");
    expect(value.at("role") == "client" || value.at("role") == "agent", "invalid role");
    for (const auto* name : {"pid", "run_id", "utc_ms", "monotonic_ms", "sequence"}) {
        expect(value.at(name).is_number_unsigned(), "nonnumeric timing or process identity");
        expect(value.at(name).get<std::uint64_t>() > 0U, "missing timing or process identity");
    }
    std::set<std::string> events, fields;
    for (unsigned index = 0; index <= static_cast<unsigned>(Event::AutomaticStop); ++index)
        events.insert(std::string(eventName(static_cast<Event>(index))));
    for (unsigned index = 0; index <= static_cast<unsigned>(Field::TlsIntercepted); ++index)
        fields.insert(std::string(fieldName(static_cast<Field>(index))));
    expect(events.contains(value.at("event").get<std::string>()), "event escaped allowlist");
    expect(value.at("fields").is_object() && value.at("fields").size() <= MaximumDiagnosticEventFields,
        "unbounded fields");
    for (const auto& [key, item] : value.at("fields").items()) {
        expect(fields.contains(key), "field escaped allowlist");
        expect(item.is_number_unsigned(), "free text, array, or object field escaped boundary");
    }
}

void allNamesAreFixedAndInvalidEnumsAreEmpty()
{
    std::set<std::string_view> events, fields;
    for (unsigned index = 0; index <= static_cast<unsigned>(Event::AutomaticStop); ++index) {
        const auto name = eventName(static_cast<Event>(index));
        expect(!name.empty() && events.insert(name).second, "duplicate or missing event name");
    }
    for (unsigned index = 0; index <= static_cast<unsigned>(Field::TlsIntercepted); ++index) {
        const auto name = fieldName(static_cast<Field>(index));
        expect(!name.empty() && fields.insert(name).second, "duplicate or missing field name");
    }
    expect(eventName(static_cast<Event>(255)).empty(), "invalid event has name");
    expect(fieldName(static_cast<Field>(255)).empty(), "invalid field has name");
    expect(eventName(Event::AutomaticStop) == "automatic_stop" &&
        fieldName(Field::AutomaticStopReason) == "automatic_stop_reason" &&
        fieldName(Field::LastProofError) == "last_proof_error" &&
        fieldName(Field::ProofKind) == "proof_kind" &&
        fieldName(Field::TlsIntercepted) == "tls_intercepted", "failover decision diagnostics names changed");
    expect(eventName(Event::DeadlineExpired) == "deadline_expired", "expiry name changed");
    expect(fieldName(Field::DurationMilliseconds) == "duration_milliseconds", "duration name changed");
    expect(fieldName(Field::AdapterError) == "adapter_error", "adapter stage name changed");
    expect(fieldName(Field::ReadinessMissing) == "readiness_missing", "readiness name changed");
    expect(fieldName(Field::RuntimeSlot) == "runtime_slot" &&
        static_cast<unsigned>(Field::RuntimeSlot) == static_cast<unsigned>(Field::NativeSubstep) + 1U,
        "runtime slot attribution was not appended after existing field ordinals");
    expect(static_cast<unsigned>(Field::CleanupDebtKind) == 84U &&
        static_cast<unsigned>(Field::CleanupDebtPredicate) == 85U &&
        static_cast<unsigned>(Field::ProtectionStoreError) == 86U &&
        fieldName(Field::CleanupDebtKind) == "cleanup_debt_kind" &&
        fieldName(Field::CleanupDebtPredicate) == "cleanup_debt_predicate" &&
        fieldName(Field::ProtectionStoreError) == "protection_store_error",
        "appended cleanup debt diagnostic ordinals/names changed");
    expect(static_cast<unsigned>(Event::RouteWithdrawal) == 42U &&
        static_cast<unsigned>(Event::RoutePresence) == 43U &&
        static_cast<unsigned>(Field::InterfaceLuid) == 87U &&
        static_cast<unsigned>(Field::PrefixLength) == 91U &&
        eventName(Event::RouteWithdrawal) == "route_withdrawal" &&
        eventName(Event::RoutePresence) == "route_presence" &&
        fieldName(Field::InterfaceLuid) == "interface_luid" &&
        fieldName(Field::RouteReason) == "route_reason",
        "route diagnostics must append fixed numeric adapter and reason fields");
    expect(static_cast<unsigned>(Field::ConditionDigest0) == 92U &&
        static_cast<unsigned>(Field::ApplicationIdBytes) == 96U &&
        fieldName(Field::ConditionDigest0) == "condition_digest_0" &&
        fieldName(Field::ConditionDigest3) == "condition_digest_3" &&
        fieldName(Field::ApplicationIdBytes) == "application_id_bytes",
        "WFP condition provenance must append numeric-only fields without changing old ordinals");
    expect(static_cast<unsigned>(Event::ForeignRouteAssessment) == 44U &&
        static_cast<unsigned>(Field::RouteAssessment) == 97U &&
        static_cast<unsigned>(Field::OwnedInterfaceLuid) == 103U &&
        eventName(Event::ForeignRouteAssessment) == "foreign_route_assessment" &&
        fieldName(Field::RouteAssessment) == "route_assessment" &&
        fieldName(Field::NetworkChangeFlags) == "network_change_flags" &&
        fieldName(Field::ProposedRouteCount) == "proposed_route_count" &&
        fieldName(Field::BypassPrefixCount) == "bypass_prefix_count" &&
        fieldName(Field::DnsServerCount) == "dns_server_count" &&
        fieldName(Field::ProbeTargetCount) == "probe_target_count" &&
        fieldName(Field::OwnedInterfaceLuid) == "owned_interface_luid",
        "foreign assessment provenance must preserve old ordinals and numeric-only allowlists");
    expect(static_cast<unsigned>(Field::RouteMetric) == 104U &&
        static_cast<unsigned>(Field::OwnedRouteMetric) == 106U &&
        fieldName(Field::RouteMetric) == "route_metric" &&
        fieldName(Field::OwnedPrefixLength) == "owned_prefix_length" &&
        fieldName(Field::OwnedRouteMetric) == "owned_route_metric",
        "route dominance witness must retain fixed numeric fields");
    expect(static_cast<unsigned>(Field::ListenerProcessId) == 107U &&
        static_cast<unsigned>(Field::ListenerScopeId) == 118U &&
        fieldName(Field::ListenerProcessId) == "listener_process_id" &&
        fieldName(Field::ListenerHeldProcessId) == "listener_held_process_id" &&
        fieldName(Field::ListenerHeldProcessIdAfter) == "listener_held_process_id_after" &&
        fieldName(Field::ListenerConditions) == "listener_conditions" &&
        fieldName(Field::ListenerIpv4Rows) == "listener_ipv4_rows" &&
        fieldName(Field::ListenerIpv6Rows) == "listener_ipv6_rows" &&
        fieldName(Field::ListenerRowCount) == "listener_row_count" &&
        fieldName(Field::ListenerRowsDropped) == "listener_rows_dropped" &&
        fieldName(Field::ListenerLocalPort) == "listener_local_port" &&
        fieldName(Field::ListenerLocalAddress0) == "listener_local_address_0" &&
        fieldName(Field::ListenerLocalAddress1) == "listener_local_address_1" &&
        fieldName(Field::ListenerScopeId) == "listener_scope_id",
        "local listener diagnostics must append fixed numeric names without changing old ordinals");
    expect(static_cast<unsigned>(Field::ListenerNativeState) == 119U &&
        static_cast<unsigned>(Field::ListenerIpv4PidRows) == 120U &&
        static_cast<unsigned>(Field::ListenerIpv6PidRows) == 121U &&
        fieldName(Field::ListenerNativeState) == "listener_native_state" &&
        fieldName(Field::ListenerIpv4PidRows) == "listener_ipv4_pid_rows" &&
        fieldName(Field::ListenerIpv6PidRows) == "listener_ipv6_pid_rows",
        "raw TCP state and PID-owned counts must remain append-only numeric diagnostics");
    expect(eventName(Event::TunnelProbe) == "tunnel_probe" &&
        fieldName(Field::ProbeBinding) == "probe_binding" &&
        fieldName(Field::SystemError) == "system_error", "tunnel probe names changed");
    expect(eventName(Event::ApiUdpDiagnostics) == "api_udp_diagnostics" &&
        fieldName(Field::UdpDiagnosticsAvailable) == "udp_diagnostics_available" &&
        fieldName(Field::UdpWriteAttempts) == "udp_write_attempts" &&
        fieldName(Field::UdpWriteErrors) == "udp_write_errors" &&
        fieldName(Field::UdpFirstAcceptedMilliseconds) == "udp_first_accepted_milliseconds",
        "UDP diagnostics names changed");
    expect(eventName(Event::StandbyTransition) == "standby_transition" &&
        fieldName(Field::WalPhase) == "wal_phase" &&
        fieldName(Field::RoleGeneration) == "role_generation" &&
        static_cast<unsigned>(Field::StandbyPhase) == 122U &&
        fieldName(Field::StandbyPhase) == "standby_phase" &&
        fieldName(Field::CandidateFingerprint) == "candidate_fingerprint" &&
        fieldName(Field::StandbyState) == "standby_state" &&
        fieldName(Field::StandbyReason) == "standby_reason" &&
        fieldName(Field::StandbyErrorCode) == "standby_error_code" &&
        fieldName(Field::SessionError) == "session_error" &&
        fieldName(Field::TransportError) == "transport_error",
        "standby transition names changed");
    expect(eventName(Event::MemoryBudgetExceeded) == "memory_budget_exceeded" &&
        fieldName(Field::PrivateBytes) == "private_bytes" &&
        fieldName(Field::LimitBytes) == "limit_bytes", "memory budget names changed");
    expect(static_cast<unsigned>(Field::HelperExitCode) == 63U && static_cast<unsigned>(Field::UdpHelperError) == 64U &&
        fieldName(Field::HelperExitCode) == "helper_exit_code" && fieldName(Field::UdpHelperError) == "udp_helper_error",
        "appended helper diagnostic ordinals/names changed");
    expect(eventName(Event::RouteSwitched) == "route_switched" &&
        eventName(Event::RouteSwitchDecision) == "route_switch_decision" &&
        fieldName(Field::HandshakeAgeBucket) == "handshake_age_bucket" &&
        fieldName(Field::PeerRxDelta) == "peer_rx_delta" &&
        fieldName(Field::ProbeState) == "probe_state" &&
        fieldName(Field::PeerStatisticsAvailable) == "peer_statistics_available" &&
        fieldName(Field::SwitchDecision) == "switch_decision" &&
        fieldName(Field::EngineHealthy) == "engine_healthy" &&
        fieldName(Field::NativeAuthenticated) == "native_authenticated" &&
        fieldName(Field::HardFailure) == "hard_failure",
        "route switch health diagnostics escaped fixed names");
    expect(static_cast<unsigned>(Field::TlsFailureFlags) == 74U &&
        fieldName(Field::TlsFailureFlags) == "tls_failure_flags", "appended TLS failure ordinal/name changed");
    expect(static_cast<unsigned>(Field::StageProfileFailure) == 75U &&
        fieldName(Field::StageProfileFailure) == "stage_profile_failure", "StageProfile failure name changed");
}

void correlatedSpansUseMonotonicNumericFieldsAndRestoreContext()
{
    Fixture fixture;
    fixture.begin();
    const auto started = SpanClock::now() - 20ms;
    const auto trace = requestTrace("12345678-9abc-4def-8123-456789abcdef", 3U, started);
    expect(trace.correlationHigh == 0x123456789abc4defULL &&
        trace.correlation == 0x8123456789abcdefULL, "random request correlation changed");
    const auto refused = requestTrace("private-request-text", 5U);
    expect(refused.correlation == 0U && refused.correlationHigh == 0U,
        "arbitrary request data entered diagnostics");
    const auto previous = currentRequestTrace;
    {
        RequestTraceScope scope(trace);
        DiagnosticSpan span(SpanPhase::JournalPrepare);
        span.finish(); span.finish();
        expect(currentRequestTrace.command == 3U, "request trace scope missing");
    }
    expect(currentRequestTrace.correlation == previous.correlation &&
        currentRequestTrace.command == previous.command, "nested request trace leaked");
    stop();
    const auto entries = records(fixture.directory);
    expect(entries.size() == 1U, "span completion emitted duplicate events");
    validate(entries.front());
    const auto& fields = entries.front().at("fields");
    expect(fields.at("request_correlation") == trace.correlation &&
        fields.at("request_correlation_high") == trace.correlationHigh &&
        fields.at("command") == 3U && fields.at("span_phase") == 9U &&
        fields.at("elapsed_microseconds").get<std::uint64_t>() >= 20000U &&
        fields.at("elapsed_microseconds") >= fields.at("duration_microseconds"),
        "span correlation or monotonic duration missing");
    expect(static_cast<unsigned>(Event::AgentCallBegin) == 36U &&
        static_cast<unsigned>(Field::RequestCorrelation) == 76U,
        "diagnostics were not appended after existing ordinals");
}

void connectSubspansPreserveOrdinalsAndWorkerCorrelation()
{
    static_assert(static_cast<std::uint64_t>(SpanPhase::NativeLibraryCreate) == 18U);
    static_assert(static_cast<std::uint64_t>(SpanPhase::CoordinatorAuthorityAdopt) == 19U);
    Fixture fixture;
    fixture.begin();
    const auto origin = SpanClock::time_point{} + 1s;
    const auto trace = requestTrace("12345678-9abc-4def-8123-456789abcdef", 3U, origin);
    const auto previous = currentRequestTrace;
    auto worker = std::async(std::launch::async, [trace, origin] {
        const RequestTraceScope scope(trace);
        recordSpan(Event::ConnectPhase, SpanPhase::CoordinatorOwnerCleanup, trace,
            origin + 10ms, origin + 15ms);
        {
            const RequestTraceScope nested(requestTrace("fedcba98-7654-4321-8123-456789abcdef", 34U, origin));
            expect(currentRequestTrace.command == 34U, "nested worker trace did not bind");
        }
        expect(currentRequestTrace.correlation == trace.correlation && currentRequestTrace.command == 3U,
            "nested worker trace changed cleanup correlation");
        recordSpan(Event::ConnectPhase, SpanPhase::StrictDebtProof, currentRequestTrace,
            origin + 11ms, origin + 13ms);
    });
    worker.get();
    expect(currentRequestTrace.correlation == previous.correlation && currentRequestTrace.command == previous.command,
        "worker trace leaked onto caller thread");
    stop();
    const auto entries = records(fixture.directory);
    expect(entries.size() == 2U, "connect subspans were missing or duplicated");
    for (const auto& entry : entries) {
        validate(entry);
        const auto& fields = entry.at("fields");
        expect(fields.at("request_correlation") == trace.correlation &&
            fields.at("request_correlation_high") == trace.correlationHigh && fields.at("command") == 3U,
            "worker span lost an exact correlation half");
    }
    const auto& cleanup = entries[0].at("fields");
    const auto& proof = entries[1].at("fields");
    expect(cleanup.at("duration_microseconds") == 5000U && cleanup.at("elapsed_microseconds") == 15000U &&
        proof.at("duration_microseconds") == 2000U && proof.at("elapsed_microseconds") == 13000U,
        "fake-clock duration/offset accounting changed");
}

void userSwitchHoldsAcrossRestartsAndLeavesTheDiskAlone()
{
    Fixture fixture;
    bool off = true;
    unsigned stores = 0U;
    bool storageWorks = true;
    const auto make = [&] {
        return std::make_unique<DiagnosticLogSwitch>([&off] { return off; }, [&](const bool value) {
            ++stores;
            if (storageWorks) off = value;
            return storageWorks;
        });
    };
    const Options options{fixture.directory, Role::Agent, 2U * 1024U * 1024U};
    auto log = make();
    expect(!log->setEnabled(true), "the switch acted before the agent had its log directory");
    expect(log->start(options, 1U) && !status().active && !std::filesystem::exists(fixture.directory),
        "a log the user turned off was opened at start");
    record(Event::ConnectPhase, {{Field::Ready, 1U}});
    expect(log->setEnabled(true) && status().active && !off, "turning the log on did not open it");
    record(Event::ConnectPhase, {{Field::Ready, 1U}});
    expect(log->setEnabled(true) && stores == 1U, "repeating the same choice wrote to disk");
    expect(log->setEnabled(false) && !status().active && off && stores == 2U, "turning the log off left it open");
    record(Event::ConnectPhase, {{Field::Ready, 1U}});
    expect(records(fixture.directory).size() == 3U, "the log holds more than start, one event and stop");
    log->stop();
    log = make();
    expect(log->start(options, 1U) && !status().active, "the choice was lost over a restart");
    storageWorks = false;
    expect(!log->setEnabled(true) && status().active, "an unsaved choice was reported as saved or not applied");
    log->stop();
    expect(!status().active && !log->setEnabled(true), "the log reopened after the agent stopped");
}

void eraseDeletesEveryLogFileAndNothingElse()
{
    Fixture fixture;
    const Options agent{fixture.directory, Role::Agent, 2U * 1024U * 1024U};
    expect(erase(agent) && !std::filesystem::exists(fixture.directory), "erasing without a log created its directory");
    expect(start(agent), "the log did not start");
    record(Event::ConnectPhase, {{Field::Ready, 1U}});
    stop();
    // Every generation, the decision series and the other client slots.
    const auto copyLog = [&](const char* name) {
        std::filesystem::copy_file(fixture.directory / "diagnostic-current.jsonl", fixture.directory / name);
    };
    for (const auto* name : {"diagnostic-3.jsonl", "diagnostic-client-1-current.jsonl", "diagnostic-client-3-2.jsonl"})
        copyLog(name);
#ifdef _WIN32
    copyLog("diagnostic-decisions-current.jsonl");
    copyLog("diagnostic-client-2-decisions-1.jsonl");
#endif
    copyLog("notes.jsonl");
    const auto logs = [&] {
        std::size_t count = 0U;
        for (const auto& entry : std::filesystem::directory_iterator(fixture.directory))
            if (entry.path().filename().string().starts_with("diagnostic-")) ++count;
        return count;
    };
    expect(erase(agent) && std::filesystem::exists(fixture.directory / "diagnostic-client-1-current.jsonl") &&
        !std::filesystem::exists(fixture.directory / "diagnostic-3.jsonl"), "the agent erased the wrong files");
    const Options client{fixture.directory, Role::Client, 2U * 1024U * 1024U};
    expect(erase(client) && logs() == 0U && std::filesystem::exists(fixture.directory / "notes.jsonl"),
        "log files were left or another file was deleted");

    expect(start(client), "the log did not start after erasing");
    record(Event::ConnectPhase, {{Field::Ready, 1U}});
    expect(!erase(client) && std::filesystem::exists(fixture.directory / "diagnostic-current.jsonl"),
        "a log that is still being written was reported as erased");
    stop();
    expect(erase(client) && logs() == 0U, "the closed log was not erased");
}

void eraseKeepsTheUserSwitch()
{
    Fixture fixture;
    bool off = false;
    DiagnosticLogSwitch log([&off] { return off; }, [&off](const bool value) { off = value; return true; });
    expect(!log.erase(), "the agent erased before it had its log directory");
    expect(log.start({fixture.directory, Role::Agent, 2U * 1024U * 1024U}, 1U), "the log did not start");
    record(Event::ConnectPhase, {{Field::Ready, 1U}});
    expect(log.erase() && status().active && !off, "erasing turned the log off");
    record(Event::ConnectPhase, {{Field::Ready, 1U}});
    expect(log.setEnabled(false), "turning the log off failed");
    // Start, one event and stop: nothing from before the erase.
    expect(records(fixture.directory).size() == 3U, "old entries survived the erase");
    expect(log.erase() && !status().active && off &&
        !std::filesystem::exists(fixture.directory / "diagnostic-current.jsonl"), "a log that is off was not erased");
}

void steadyPollsCoalesceOnlyPhaseDetail()
{
    Fixture fixture;
    fixture.begin();
    PollLog log;
    const auto start = SpanClock::now();
    const auto poll = [&](const unsigned seconds, const bool healthy, const unsigned elapsedMs) {
        DiagnosticPhaseBatch batch;
        record(Event::AgentRequestSpan, {{Field::Command, 34U}});
        record(Event::ConnectPhase, {{Field::Ready, healthy}});
        record(Event::StandbyTransition, {{Field::Ready, healthy}});
        if (!log.recordDetail({healthy}, start + std::chrono::seconds(seconds),
                std::chrono::milliseconds(elapsedMs), 34U)) batch.discard();
    };
    poll(0U, true, 1U);
    poll(1U, true, 2U);
    poll(2U, true, 5U);
    poll(60U, true, 1U);
    poll(61U, true, 2U);
    poll(62U, false, 1U);
    {
        DiagnosticPhaseBatch batch;
        record(Event::ConnectPhase, {{Field::Ready, 0U}});
        record(Event::ProtectionRelease, {{Field::Success, 0U}});
        expect(batch.required(), "protection release did not preserve its enclosing phase detail");
        batch.discard();
    }
    {
        // A quiet poll loses its timings, not the change it reported.
        DiagnosticPhaseBatch batch;
        record(Event::ConnectPhase, {{Field::Configured, 1U}, {Field::SpanPhase, 7U}});
        record(Event::ConnectPhase, {{Field::Configured, 2U}});
        batch.discardTimings();
    }
    stop();

    unsigned requestSpans = 0U, connectPhases = 0U, standbyEvents = 0U, reportedChanges = 0U;
    std::vector<Json> summaries;
    for (const auto& entry : records(fixture.directory)) {
        validate(entry);
        if (entry.at("event") == "agent_request_span") ++requestSpans;
        if (entry.at("event") == "connect_phase") {
            ++connectPhases;
            const auto& fields = entry.at("fields");
            if (fields.contains("configured")) {
                ++reportedChanges;
                expect(!fields.contains("span_phase"), "discarded poll timing reached the log");
            }
        }
        if (entry.at("event") == "standby_transition") ++standbyEvents;
        if (entry.at("event") == "poll_summary") summaries.push_back(entry.at("fields"));
    }
    expect(requestSpans == 3U && connectPhases == 5U && standbyEvents == 6U && reportedChanges == 1U,
        "poll did not retain first, periodic and changed spans or suppressed other events");
    expect(summaries.size() == 2U && summaries[0].at("command") == 34U &&
        summaries[0].at("count") == 2U && summaries[0].at("duration_microseconds") == 5000U &&
        summaries[0].at("health_window_milliseconds") == 60000U &&
        summaries[1].at("count") == 1U && summaries[1].at("duration_microseconds") == 2000U,
        "poll summary omitted the window, count or maximum suppressed duration");

    fixture.begin();
    {
        DiagnosticPhaseBatch batch;
        record(Event::ConnectPhase, {{Field::Operation, 1U}});
        stop();
        fixture.begin();
        record(Event::ConnectPhase, {{Field::Operation, 2U}});
    }
    stop();
    const auto afterRestart = records(fixture.directory);
    std::vector<std::uint64_t> operations;
    for (const auto& entry : afterRestart) {
        if (entry.at("event") == "connect_phase" && entry.at("fields").contains("operation"))
            operations.push_back(entry.at("fields").at("operation").get<std::uint64_t>());
    }
    expect(operations == std::vector<std::uint64_t>{2U}, "phase batch crossed a diagnostic run boundary");
}

void stableLanDnsPollsProduceOneMinuteSummary()
{
    Fixture fixture;
    fixture.begin(Role::Agent);
    PollLog log;
    const auto started = SpanClock::now();
    const auto observe = [&](const auto at, const std::uint64_t reason) {
        if (log.recordDetail({1U, reason, 2U, 3U, 2U}, at, 4ms, 0U, SpanPhase::LanDnsDiscovery,
                false, PollLog::PeriodicRecord::SummaryOnly)) {
            record(Event::LanDnsDecision, {{Field::LanDnsReason, reason}});
        }
    };
    for (unsigned poll = 0U; poll <= 30U; ++poll)
        observe(started + std::chrono::seconds{poll * 2U}, 1U);
    observe(started + 62s, 2U);
    stop();
    const auto entries = records(fixture.directory);
    expect(entries.size() == 3U && entries[0].at("fields").at("lan_dns_reason") == 1U &&
        entries[1].at("event") == "poll_summary" &&
        entries[1].at("fields").at("span_phase") == static_cast<unsigned>(SpanPhase::LanDnsDiscovery) &&
        entries[1].at("fields").at("health_window_milliseconds") == 60000U &&
        entries[1].at("fields").at("count") == 30U &&
        entries[2].at("fields").at("lan_dns_reason") == 2U,
        "LAN DNS polls must retain changed decisions and one periodic summary");
}

void schemaAllowlistAndMaximumNumericValues()
{
    Fixture fixture;
    fixture.begin(Role::Agent);
    for (unsigned index = 0; index <= static_cast<unsigned>(Event::AutomaticStop); ++index)
        record(static_cast<Event>(index));
    for (unsigned index = 0; index <= static_cast<unsigned>(Field::TlsIntercepted); ++index)
        record(Event::RuntimeFailure, {{static_cast<Field>(index), (std::numeric_limits<std::uint64_t>::max)()}});
    stop();
    expect(!status().active && !status().writeFailed && status().dropped == 0U, "ordinary trace was lost");
    const auto entries = records(fixture.directory);
    const auto expectedEntries = static_cast<std::size_t>(Event::AutomaticStop)
        + static_cast<std::size_t>(Field::TlsIntercepted) + 2U;
    expect(entries.size() == expectedEntries, "allowlisted trace incomplete");
    std::uint64_t sequence = 0;
    for (const auto& entry : entries) {
        validate(entry);
        expect(entry.at("role") == "agent", "agent role not retained");
        expect(entry.at("sequence") == ++sequence, "sequence not increasing");
        for (const auto& [key, item] : entry.at("fields").items()) {
            (void)key;
            expect(item == (std::numeric_limits<std::uint64_t>::max)(), "numeric value narrowed");
        }
    }
}

void idleWriterReceivesEventsAndStopsWithoutPolling()
{
    Fixture fixture;
    for (unsigned iteration = 0U; iteration < 16U; ++iteration) {
        fixture.begin();
        // Exercise publication and shutdown after the consumer has parked.
        std::this_thread::sleep_for(2ms);
        record(Event::ProcessStarted, {{Field::Epoch, iteration}});
        expect(flushForCrash(), "parked writer missed a publication notification");
        std::this_thread::sleep_for(2ms);
        stop();
        expect(!status().writeFailed, "parked writer failed during shutdown");
    }
    expect(records(fixture.directory).size() == 16U, "idle publication or shutdown lost records");
}

void malformedInputDropsWholeEvent()
{
    Fixture fixture;
    fixture.begin();
    record(static_cast<Event>(255));
    record(Event::RuntimeFailure, {{static_cast<Field>(255), 1U}});
    record(Event::RuntimeFailure, {{Field::Error, 1U}, {Field::Error, 2U}});
    record(Event::RuntimeFailure, {
        {Field::Error, 1}, {Field::ApiError, 1}, {Field::ProfileError, 1}, {Field::ActivationError, 1},
        {Field::AgentError, 1}, {Field::CatalogError, 1}, {Field::TrustError, 1}, {Field::CacheError, 1},
        {Field::GuardError, 1}, {Field::EnrollmentState, 1}, {Field::ConnectionState, 1}, {Field::ProtectionState, 1},
        {Field::Protocol, 1}, {Field::Command, 1}, {Field::HttpStatus, 1}, {Field::Count, 1},
        {Field::Operation, 1}, {Field::LastProofError, 10013U}, {Field::ProbeAgeMilliseconds, 1150U},
        {Field::ProofKind, 2U},
    });
    record(Event::CleanupResult, {
        {Field::Error, 1}, {Field::ApiError, 1}, {Field::ProfileError, 1}, {Field::ActivationError, 1},
        {Field::AgentError, 1}, {Field::CatalogError, 1}, {Field::TrustError, 1}, {Field::CacheError, 1},
        {Field::GuardError, 1}, {Field::EnrollmentState, 1}, {Field::ConnectionState, 1}, {Field::ProtectionState, 1},
        {Field::Protocol, 1}, {Field::Command, 1}, {Field::HttpStatus, 1}, {Field::Count, 1},
        {Field::LastProofError, 10013U}, {Field::ProbeAgeMilliseconds, 1150U},
        {Field::ProofKind, 2U},
    });
    stop();
    expect(status().dropped == 4U && !status().writeFailed, "malformed event accounting changed");
    std::uint64_t dropped = 0;
    std::size_t accepted = 0;
    for (const auto& entry : records(fixture.directory)) {
        validate(entry);
        if (entry.at("event") == "logs_dropped") dropped += entry.at("fields").at("count").get<std::uint64_t>();
        else {
            ++accepted;
            expect(entry.at("event") == "cleanup_result" &&
                entry.at("fields").size() == MaximumDiagnosticEventFields &&
                entry.at("fields").at("last_proof_error") == 10013U &&
                entry.at("fields").at("probe_age_milliseconds") == 1150U &&
                entry.at("fields").at("proof_kind") == 2U,
                "part of a malformed event was written or maximum-sized record was truncated");
        }
    }
    expect(dropped == 4U && accepted == 1U, "drop marker missing");
    const auto recent = readRecent();
    const auto complete = std::ranges::find(recent.events, Event::CleanupResult, &RecentLogEntry::event);
    expect(complete != recent.events.end() && complete->count == MaximumDiagnosticEventFields &&
        complete->fields.back().field == Field::ProofKind && complete->fields.back().value == 2U,
        "recent diagnostics omitted the last field of a maximum-sized record");
}

void crashFlushDrainsWithoutStopping()
{
    Fixture fixture;
    expect(!flushForCrash(), "inactive crash flush reported success");
    fixture.begin();
    record(Event::RuntimeFailure, {{Field::Operation, 740U}, {Field::Error, 1U}, {Field::SystemError, 0x40000015U}});
    expect(flushForCrash(), "crash flush did not drain the admitted fatal event");
    expect(status().active && !status().writeFailed, "crash flush stopped or damaged the logger");
    const auto written = records(fixture.directory);
    expect(written.size() == 1U && written.front().at("event") == "runtime_failure" &&
        written.front().at("fields").at("operation") == 740U,
        "crash flush returned before the fatal event reached storage");
    stop();
    expect(!flushForCrash(), "stopped crash flush reported success");
}

#ifdef _WIN32
void nativeFlushesAreBatchedAndDecisionsArePrompt()
{
    for (const auto role : {Role::Client, Role::Agent}) {
        Fixture fixture;
        expect(start({fixture.directory, role, AgentDiagnosticFileBytes, WindowsDecisionFileBytes}),
            "dual-series logger did not start");
        for (unsigned index = 0U; index < 64U; ++index)
            record(Event::AgentRequestSpan, {{Field::Count, index}});
        const auto timerDeadline = std::chrono::steady_clock::now() + 5s;
        while (status().nativeFlushes == 0U && std::chrono::steady_clock::now() < timerDeadline)
            std::this_thread::sleep_for(5ms);
        expect(status().nativeFlushes == 1U, "steady trace did not use one native timer flush");
        record(Event::RouteSwitchDecision, {{Field::Operation, 98U}});
        const auto decisionDeadline = std::chrono::steady_clock::now() + 5s;
        while (status().nativeFlushes < 2U && std::chrono::steady_clock::now() < decisionDeadline)
            std::this_thread::sleep_for(5ms);
        expect(status().nativeFlushes == 2U, "decision series did not flush automatically");
        record(Event::RuntimeFailure, {{Field::Operation, 99U}});
        expect(flushForCrash() && status().nativeFlushes == 3U, "crash did not flush pending trace");
        record(Event::ProcessStopping);
        stop();
        expect(status().nativeFlushes == 4U, "exit did not flush pending trace");
        expect(records(fixture.directory).size() == 67U, "flush batching lost entries");
    }
}
#endif

void highestHelperErrorFieldCoexistsWithGenericError()
{
    Fixture fixture;
    fixture.begin();
    record(Event::ApiUdpDiagnostics, {{Field::Error, 1U}, {Field::UdpHelperError, 8U}});
    stop();
    const auto written = records(fixture.directory);
    expect(status().dropped == 0U && written.size() == 1U,
        "field 64 must not collide with field zero or drop UDP failure evidence");
    const auto& entry = written.front();
    validate(entry);
    expect(entry.at("event") == "api_udp_diagnostics" &&
        entry.at("fields").at("error") == 1U &&
        entry.at("fields").at("udp_helper_error") == 8U,
        "UDP error record must retain generic and precise TLS failure fields");
}

void optionsAreBoundedAndDisabledCallsAreHarmless()
{
    Fixture fixture;
    for (const auto bytes : std::array<std::uint64_t, 4>{0U, 4095U, AgentDiagnosticFileBytes + 1U, (std::numeric_limits<std::uint64_t>::max)()}) {
        expect(!start({fixture.directory, Role::Client, bytes}), "unbounded rotation size accepted");
        expect(!status().active && status().writeFailed, "startup failure not observable");
        record(Event::RuntimeFailure);
        stop();
    }
    expect(!start({fixture.directory, static_cast<Role>(255), 4096}), "unknown role accepted");
    expect(!std::filesystem::exists(fixture.directory), "invalid options mutated storage");
    fixture.begin(Role::Client, 4096U);
    expect(!start({fixture.parent / "other", Role::Agent}), "active singleton reconfigured");
    record(Event::ProcessStarted);
    stop();
    expect(!status().writeFailed && records(fixture.directory).size() == 1U, "duplicate start damaged active sink");
    record(Event::RuntimeFailure);
    stop();
    expect(records(fixture.directory).size() == 1U, "stopped sink accepted event");
}

void restartPreservesHistoryAndSeparatesRuns()
{
    Fixture fixture;
    fixture.begin();
    record(Event::ProcessStarted, {{Field::VersionMajor, 3U}});
    stop();
    const auto old = read(fixture.directory / "diagnostic-current.jsonl");
    fixture.begin();
    stop();
    expect(read(fixture.directory / "diagnostic-current.jsonl") == old, "empty restart truncated history");
    fixture.begin();
    record(Event::ProcessStopping, {{Field::Success, 1U}});
    stop();
    expect(read(fixture.directory / "diagnostic-current.jsonl").starts_with(old), "restart did not append");
    const auto entries = records(fixture.directory);
    expect(entries.size() == 2U && entries[0].at("run_id") != entries[1].at("run_id"), "run ID reused");
    expect(entries[0].at("sequence") == 1 && entries[1].at("sequence") == 1, "run sequence did not restart");
}

void rotationKeepsExactlyBoundedFiles()
{
    Fixture fixture;
    fixture.begin(Role::Client, 4096U);
    for (std::uint64_t index = 0U; index < 300U; ++index) record(Event::SessionStateChanged, {{Field::Count, index}});
    stop();
    expect(!status().writeFailed && status().dropped == 0U, "bounded trace unexpectedly lost");
    const std::set<std::string> allowed{
        ".diagnostic.lock", "diagnostic-current.jsonl", "diagnostic-1.jsonl", "diagnostic-2.jsonl", "diagnostic-3.jsonl",
    };
    std::size_t count = 0U;
    for (const auto& entry : std::filesystem::directory_iterator(fixture.directory)) {
        ++count;
        expect(allowed.contains(entry.path().filename().string()), "unexpected temporary or unbounded file");
        expect(entry.is_regular_file() && entry.file_size() <= 4096U, "rotation exceeded bound");
    }
    expect(count == 5U, "current plus three history files not maintained");
    const auto entries = records(fixture.directory);
    expect(!entries.empty() && entries.size() < 300U && entries.back().at("fields").at("count") == 299U,
        "rotation lost newest event");
    for (const auto& entry : entries) validate(entry);
}

#ifdef _WIN32
void pollRotationPreservesDecisionsAcrossRestart()
{
    Fixture fixture;
    const Options options{fixture.directory, Role::Client, 4096U, 4096U};
    expect(start(options), "private decision sink did not start");
    record(Event::RouteSwitchDecision, {{Field::SwitchDecision, 1U}});
    record(Event::StandbyTransition, {{Field::LastProofError, 10013U}});
    record(Event::AutomaticStop, {{Field::AutomaticStopReason, 1U}});
    for (std::uint64_t index = 0U; index < 300U; ++index) {
        record(Event::PollSummary, {{Field::Count, index}});
    }
    stop();
    expect(!status().writeFailed && status().dropped == 0U, "rotating client trace lost admitted entries");
    const auto decisionFile = fixture.directory / "diagnostic-decisions-current.jsonl";
    const auto originalDecisions = read(decisionFile);
    const auto entries = records(fixture.directory);
    expect(entries.size() > 3U && entries.size() < 303U &&
        entries.front().at("event") == "route_switch_decision" &&
        entries[1].at("event") == "standby_transition" &&
        entries[2].at("event") == "automatic_stop" &&
        entries[3].at("sequence").get<std::uint64_t>() > 4U &&
        entries.back().at("fields").at("count") == 299U,
        "trace rotation discarded decisions or failed to rotate early poll noise");
    expect(std::filesystem::exists(fixture.directory / "diagnostic-3.jsonl") &&
        !std::filesystem::exists(fixture.directory / "diagnostic-decisions-1.jsonl"),
        "polls rotated the decision series");
    expect(start(options), "decision sink did not restart");
    record(Event::RouteSwitched);
    stop();
    expect(!status().writeFailed && read(decisionFile).starts_with(originalDecisions),
        "restart failed to append to the decision series");
}
#endif

void agentRetentionPreservesBusyTraceAndSafetyMarkers()
{
    Fixture fixture;
    fixture.begin(Role::Agent, AgentDiagnosticFileBytes);
    constexpr std::uint64_t Count = 12000U;
    constexpr std::array<std::uint64_t, 8> markers{760U, 776U, 777U, 778U, 779U, 780U, 781U, 782U};
    // One volume-test bound, never renewed by a batch. The existing CTest
    // suite limit is 180 seconds; leave room for the other cases and cleanup.
    const auto retentionDeadline = std::chrono::steady_clock::now() + 120s;
    for (std::uint64_t index = 0U; index < Count; ++index) {
        record(Event::ConnectPhase, {{Field::Operation, markers[index % markers.size()]},
            {Field::Count, index}, {Field::Epoch, 2026U}, {Field::NativeSubstep, 0U},
            {Field::Success, 1U}});
        // Exercise the real writer without overflowing its producer queue.
        // Crash flush is explicitly best effort for one 200-ms call, whereas
        // this test proves ordinary volume/retention. Keep the enqueue target
        // fixed while pacing a batch; never forgive sink failure or loss.
        if ((index + 1U) % 128U == 0U) {
            bool drained = false;
            for (unsigned attempt = 1U; std::chrono::steady_clock::now() < retentionDeadline; ++attempt) {
                if (flushForCrash()) { drained = true; break; }
                const auto current = status();
                std::cout << "RETENTION_DRAIN_RETRY target=" << index + 1U
                    << " attempt=" << attempt << " active=" << current.active
                    << " write_failed=" << current.writeFailed << " dropped=" << current.dropped << '\n';
                expect(current.active && !current.writeFailed && current.dropped == 0U,
                    "agent retention pacing encountered sink failure or lost records");
            }
            expect(drained && std::chrono::steady_clock::now() < retentionDeadline,
                "agent retention volume did not drain within its fixture budget");
        }
    }
    stop();
    expect(std::chrono::steady_clock::now() < retentionDeadline,
        "agent retention final drain exceeded its fixture budget");
    expect(!status().writeFailed && status().dropped == 0U, "busy agent trace lost records");
    const auto current = fixture.directory / "diagnostic-current.jsonl";
    expect(std::filesystem::file_size(current) > 2U * 1024U * 1024U &&
        std::filesystem::file_size(current) <= AgentDiagnosticFileBytes,
        "agent history did not cross the old rotation limit within its new bound");
    const auto entries = records(fixture.directory);
    expect(entries.size() == Count && entries.front().at("fields").at("count") == 0U &&
        entries.back().at("fields").at("count") == Count - 1U,
        "busy agent history lost its beginning or end");
    for (std::size_t index = 0U; index < entries.size(); ++index)
        expect(entries[index].at("fields").at("operation") == markers[index % markers.size()],
            "760/776-782 safety markers were sampled or changed");
    fixture.begin(Role::Agent, AgentDiagnosticFileBytes);
    record(Event::RouteWithdrawal, {{Field::InterfaceLuid, 123U}, {Field::InterfaceIndex, 7U},
        {Field::Epoch, 2027U}, {Field::RouteReason, 1U}, {Field::AddressFamily, 2U},
        {Field::PrefixLength, 0U}, {Field::Success, 1U}});
    stop();
    const auto restarted = records(fixture.directory);
    expect(restarted.size() == Count + 1U, "agent restart discarded busy history");
    validate(restarted.back());
    expect(restarted.back().at("event") == "route_withdrawal" &&
        restarted.back().at("fields").at("interface_luid") == 123U &&
        restarted.back().at("fields").at("route_reason") == 1U,
        "route withdrawal lost numeric adapter/generation attribution");
}

void concurrentProducersAreBoundedAndDropsAreVisible()
{
    Fixture fixture;
    fixture.begin();
    constexpr std::uint64_t ProducerCount = 8U;
    constexpr std::uint64_t PerProducer = 2000U;
    std::vector<std::thread> producers;
    std::atomic<bool> go{false};
    for (std::uint64_t producer = 0; producer < ProducerCount; ++producer) producers.emplace_back([&, producer] {
        while (!go.load()) std::this_thread::yield();
        for (std::uint64_t index = 0; index < PerProducer; ++index)
            record(Event::SessionStateChanged, {{Field::Operation, producer}, {Field::Count, index}});
    });
    go.store(true);
    for (auto& producer : producers) producer.join();
    stop();
    expect(!status().writeFailed, "concurrent sink failed");
    expect(status().dropped > 0U, "saturation did not exercise drop path");
    std::uint64_t delivered = 0U, marked = 0U, previousSequence = 0U;
    std::set<std::pair<std::uint64_t, std::uint64_t>> unique;
    for (const auto& entry : records(fixture.directory)) {
        validate(entry);
        const auto sequence = entry.at("sequence").get<std::uint64_t>();
        expect(sequence > previousSequence, "duplicate or unordered write sequence");
        previousSequence = sequence;
        if (entry.at("event") == "logs_dropped") marked += entry.at("fields").at("count").get<std::uint64_t>();
        else {
            ++delivered;
            expect(unique.emplace(entry.at("fields").at("operation").get<std::uint64_t>(),
                entry.at("fields").at("count").get<std::uint64_t>()).second, "ring duplicated event");
        }
    }
    expect(marked == status().dropped && delivered + marked == ProducerCount * PerProducer,
        "concurrent events lost without an exact drop counter");
}

void stopRestartRacesDoNotLeakIntoInvalidStorage()
{
    Fixture fixture;
    std::atomic<bool> done{false};
    std::thread producer([&] {
        while (!done.load()) { record(Event::ConnectionStateChanged, {{Field::ConnectionState, 1U}}); std::this_thread::yield(); }
    });
    try {
        for (unsigned run = 0U; run < 20U; ++run) {
            fixture.begin();
            record(Event::ProcessStarted);
            stop();
            expect(!status().active && !status().writeFailed, "stop/start race failed");
        }
    } catch (...) { done.store(true); producer.join(); throw; }
    done.store(true);
    producer.join();
    for (const auto& entry : records(fixture.directory)) validate(entry);
}

void stoppingFlushesAllAdmittedMalformedDrops()
{
    Fixture fixture;
    for (unsigned run = 0U; run < 30U; ++run) {
        fixture.begin();
        std::atomic<bool> go{false};
        std::thread producer([&] {
            while (!go.load()) std::this_thread::yield();
            for (unsigned index = 0U; index < 1000U; ++index) record(static_cast<Event>(255));
        });
        // Guarantee one marker per run while racing the producer against the
        // worker's final drain (not only against dequeues with valid entries).
        record(static_cast<Event>(255));
        go.store(true);
        stop();
        producer.join();
        const auto currentDropped = status().dropped;
        expect(currentDropped >= 1U && !status().writeFailed, "malformed shutdown trace failed");
        const auto entries = records(fixture.directory);
        expect(!entries.empty(), "shutdown lost all drop markers");
        const auto lastRun = entries.back().at("run_id");
        std::uint64_t marked = 0U;
        for (const auto& entry : entries) if (entry.at("run_id") == lastRun) {
            expect(entry.at("event") == "logs_dropped", "malformed event was persisted");
            marked += entry.at("fields").at("count").get<std::uint64_t>();
        }
        expect(marked == currentDropped, "stop lost final admitted drop marker");
    }
}

void writerFailureIsObservableWithoutBlockingRecord()
{
    Fixture fixture;
    fixture.begin(Role::Client, 4096U);
    // A directory cannot be a history file. Rotation must fail without deleting
    // it, and the worker must retire the sink instead of silently falling back.
    const auto obstruction = fixture.directory / "diagnostic-1.jsonl";
    expect(std::filesystem::create_directory(obstruction), "failed to arrange rotation obstruction");
    for (unsigned index = 0U; index < 100U; ++index) record(Event::RuntimeFailure, {{Field::Count, index}});
    stop();
    expect(!status().active && status().writeFailed && status().dropped > 0U, "write failure was hidden");
    expect(std::filesystem::is_directory(obstruction), "unsafe target was removed");
    expect(std::filesystem::file_size(fixture.directory / "diagnostic-current.jsonl") <= 4096U, "failed writer exceeded bound");
    record(Event::RuntimeFailure);
}

#ifdef _WIN32
void rotationRecoversAfterSharingViolation()
{
    Fixture fixture;
    for (unsigned index = 0U; index < 2; ++index) {
        fixture.begin();
        for (unsigned line = 0U; line < 100U; ++line)
            record(Event::RuntimeFailure, {{Field::Count, line}});
        stop();
        if (index == 0U)
            std::filesystem::rename(fixture.directory / "diagnostic-current.jsonl",
                fixture.directory / "diagnostic-1.jsonl");
    }
    for (const auto* name : {"diagnostic-current.jsonl", "diagnostic-1.jsonl"})
        std::filesystem::resize_file(fixture.directory / name, 4000U);
    fixture.begin(Role::Client, 4096U);
    const auto history = fixture.directory / "diagnostic-1.jsonl";
    const auto reader = CreateFileW(history.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(reader != INVALID_HANDLE_VALUE, "cannot arrange a reader that denies deletion");
    record(Event::RuntimeFailure);
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (status().dropped == 0U && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(5ms);
    CloseHandle(reader);
    expect(status().active && status().dropped > 0U, "blocked rotation retired the writer or hid loss");
    const auto recoveryDeadline = std::chrono::steady_clock::now() + 5s;
    bool dropMarker = false;
    while (!dropMarker && std::chrono::steady_clock::now() < recoveryDeadline) {
        const auto page = readRecent();
        dropMarker = std::ranges::any_of(page.events, [](const auto& entry) {
            return entry.event == Event::LogsDropped;
        });
        if (!dropMarker) std::this_thread::sleep_for(20ms);
    }
    expect(dropMarker, "rotation did not retry and report the gap without a new producer");
    record(Event::RuntimeFailure, {{Field::Operation, 99U}});
    const auto writeDeadline = std::chrono::steady_clock::now() + 5s;
    do {
        std::this_thread::sleep_for(20ms);
        const auto page = readRecent();
        if (std::ranges::any_of(page.events, [](const auto& entry) {
                return entry.event == Event::RuntimeFailure && entry.count != 0U &&
                    entry.fields[0].value == 99U;
            })) {
            stop();
            expect(std::filesystem::file_size(fixture.directory / "diagnostic-current.jsonl") <= 4096U,
                "recovery exceeded the size bound");
            return;
        }
    } while (std::chrono::steady_clock::now() < writeDeadline);
    expect(false, "logging did not recover after the reader closed");
}

void decisionRotationRetainsTheBlockedTail()
{
    Fixture fixture;
    const auto current = fixture.directory / "diagnostic-decisions-current.jsonl";
    const auto history = fixture.directory / "diagnostic-decisions-1.jsonl";
    for (unsigned generation = 0U; generation < 2; ++generation) {
        expect(start({fixture.directory, Role::Agent, 4096U, 4096U}), "decision fixture could not start");
        record(Event::RouteSwitchDecision);
        stop();
        if (generation == 0U) std::filesystem::rename(current, history);
    }
    std::filesystem::resize_file(current, 4000U);
    expect(start({fixture.directory, Role::Agent, 4096U, 4096U}), "decision fixture could not restart");
    const auto reader = CreateFileW(history.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(reader != INVALID_HANDLE_VALUE, "cannot block decision rotation");
    record(Event::ConnectionCommand, {{Field::Operation, 97U}});
    record(Event::RouteSwitchDecision, {{Field::Operation, 98U}});
    record(Event::RuntimeFailure, {{Field::Operation, 99U}});
    bool traceWritten = false;
    const auto dispatched = std::chrono::steady_clock::now() + 5s;
    while (!traceWritten && std::chrono::steady_clock::now() < dispatched) {
        const auto page = readRecent();
        traceWritten = std::ranges::any_of(page.events, [](const auto& entry) {
            return entry.event == Event::RuntimeFailure;
        });
        if (!traceWritten) std::this_thread::sleep_for(10ms);
    }
    const bool crashOverstatedDurability = flushForCrash();
    CloseHandle(reader);
    expect(traceWritten && status().active && status().dropped == 0U && !crashOverstatedDurability,
        "blocked decision rotation lost decisions or incorrectly confirmed a crash flush");
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    std::vector<std::uint64_t> recovered;
    while (recovered.size() < 2U && std::chrono::steady_clock::now() < deadline) {
        recovered.clear();
        for (const auto& entry : readRecent().events)
            if (entry.event == Event::ConnectionCommand || entry.event == Event::RouteSwitchDecision)
                recovered.push_back(entry.fields[0].value);
        if (recovered.size() < 2U) std::this_thread::sleep_for(10ms);
    }
    expect(recovered == std::vector<std::uint64_t>{97U, 98U} && flushForCrash() && status().dropped == 0U,
        "blocked decision tail did not recover in order without another producer");
}
#endif

void unsafePathsAreRejectedBeforeCreation()
{
    Fixture fixture;
    std::vector<std::filesystem::path> paths{
        {}, "relative/diagnostics", fixture.parent.root_path(),
        fixture.parent / ".." / "diagnostics", fixture.parent / "." / "diagnostics",
        fixture.parent / "missing" / "diagnostics", fixture.parent / "bad:stream",
    };
#ifdef _WIN32
    paths.emplace_back(L"\\\\localhost\\share\\diagnostics");
    paths.emplace_back(L"\\\\?\\C:\\diagnostics");
    paths.push_back(fixture.parent / "NUL");
    paths.push_back(fixture.parent / "trailing.");
#else
    paths.emplace_back("//server/share/diagnostics");
#endif
    for (const auto& path : paths) {
        expect(!start({path}), "unsafe path accepted");
        expect(!status().active && status().writeFailed, "unsafe path not observable");
        stop();
    }
    expect(std::filesystem::is_empty(fixture.parent), "unsafe path validation created files");
}

#ifdef _WIN32
void everyDriveLetterUsesTheSamePurePathPolicy()
{
    // Pure lexical checks only. In particular none of these W paths is passed
    // to start(), exists(), CreateFile, a writer, or any cleanup function.
    for (const auto* text : {L"C:\\valid\\diagnostics", L"W:\\valid\\diagnostics", L"w:\\valid\\diagnostics"})
        expect(path_policy::safeDirectorySyntax(std::filesystem::path(text)), "valid fixed-drive syntax depends on its letter");
    for (const auto* text : {L"W:\\NUL\\diagnostics", L"W:\\valid\\bad:stream", L"W:\\valid\\trailing.",
            L"W:\\valid\\..\\diagnostics", L"W:\\valid\\COM1.log"})
        expect(!path_policy::safeDirectorySyntax(std::filesystem::path(text)), "unsafe syntax accepted on the W drive");
}

void unicodeNativeDirectoryWorksInTheCLocale()
{
    Fixture fixture;
    struct Locale final {
        std::locale previous{std::locale::global(std::locale::classic())};
        ~Locale() { stop(); try { std::locale::global(previous); } catch (...) {} }
    } locale;
    expect(std::locale().name() == "C", "test narrow locale was not C");
    const auto localizedParent = fixture.parent / std::filesystem::path(L"\u0418\u0432\u0430\u043d-\u4e2d\u6587-\u03a9");
    expect(std::filesystem::create_directory(localizedParent), "actual Unicode scratch parent could not be created");
    fixture.directory = localizedParent / std::filesystem::path(L"\u0436\u0443\u0440\u043d\u0430\u043b-\u00e9");
    expect(path_policy::safeDirectorySyntax(fixture.directory), "valid native Unicode path was rejected under C locale");
    fixture.begin();
    record(Event::BootstrapResult, {{Field::InitializationFailure, 1U}, {Field::SystemError, 5U}, {Field::Operation, 34U}});
    stop();
    expect(!status().writeFailed && status().dropped == 0U, "actual Unicode sink failed or dropped its numeric event");
    const auto entries = records(fixture.directory);
    expect(entries.size() == 1U, "actual Unicode sink did not persist exactly one event");
    validate(entries.front());
    expect(entries.front().at("event") == "bootstrap_result" && entries.front().at("fields").at("system_error") == 5U &&
        entries.front().at("fields").at("operation") == 34U, "Unicode sink lost numeric diagnostic details");
    expect(std::filesystem::is_regular_file(fixture.directory / "diagnostic-current.jsonl"), "Unicode sink did not create its real log");
}
#endif

void symlinkAndHardlinkFilesAreRejected()
{
    Fixture fixture;
    fixture.begin();
    record(Event::ProcessStarted);
    stop();
    const auto current = fixture.directory / "diagnostic-current.jsonl";
    const auto old = read(current);
    std::filesystem::create_hard_link(current, fixture.parent / "hardlink.jsonl");
    expect(!start({fixture.directory}), "multiply linked log file accepted");
    stop();
    expect(read(current) == old, "rejected hardlink file was mutated");
    std::filesystem::remove(fixture.parent / "hardlink.jsonl");
    const auto link = fixture.parent / "link";
    std::error_code error;
    std::filesystem::create_directory_symlink(fixture.directory, link, error);
    if (error) {
#ifdef _WIN32
        // Do not silently count unexecuted reparse coverage as a pass on a
        // host without developer-mode or symbolic-link privilege.
        throw std::runtime_error("directory symlink test requires Windows symlink privilege");
#else
        throw std::runtime_error("directory symlink fixture failed");
#endif
    }
    expect(!start({link}), "symlink directory accepted");
    stop();
    expect(read(current) == old, "symlink rejection changed target");
    std::filesystem::remove(link);
    std::filesystem::rename(current, fixture.parent / "saved.jsonl");
    std::filesystem::create_symlink(fixture.parent / "saved.jsonl", current);
    expect(!start({fixture.directory}), "symlink log file accepted");
    stop();
    expect(read(fixture.parent / "saved.jsonl") == old, "symlink log target modified");
}

void unsafeDirectoryAndFilePermissionsAreRejected()
{
    Fixture fixture;
    fixture.begin();
    record(Event::ProcessStarted);
    stop();
    const auto current = fixture.directory / "diagnostic-current.jsonl";
#ifdef _WIN32
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    expect(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;WD)", SDDL_REVISION_1,
        &descriptor, nullptr) != FALSE, "unsafe ACL fixture conversion failed");
    BOOL present = FALSE, defaulted = FALSE;
    PACL acl = nullptr;
    expect(GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) && present && acl,
        "unsafe ACL fixture missing");
    const auto result = SetNamedSecurityInfoW(const_cast<wchar_t*>(current.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr);
    LocalFree(descriptor);
    expect(result == ERROR_SUCCESS, "unsafe ACL fixture not installed");
    expect(!start({fixture.directory}), "world-accessible file ACL accepted");
    stop();
#else
    struct stat info{};
    expect(stat(fixture.directory.c_str(), &info) == 0 && (info.st_mode & 0777) == 0700, "directory is not private");
    expect(stat(current.c_str(), &info) == 0 && (info.st_mode & 0777) == 0600, "file is not private");
    expect(chmod(current.c_str(), 0644) == 0, "file fixture chmod failed");
    expect(!start({fixture.directory}), "world-readable file accepted");
    stop();
    expect(chmod(current.c_str(), 0600) == 0 && chmod(fixture.directory.c_str(), 0755) == 0,
        "directory fixture chmod failed");
    expect(!start({fixture.directory}), "nonprivate directory accepted");
    stop();
    expect(chmod(fixture.directory.c_str(), 0700) == 0, "directory fixture restore failed");
#endif
}

void nativeOwnershipLockIsExclusiveAndReusable()
{
    Fixture fixture;
    fixture.begin(Role::Agent);
    stop();
    const auto lockPath = fixture.directory / ".diagnostic.lock";
#ifdef _WIN32
    HANDLE lock = CreateFileW(lockPath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    expect(lock != INVALID_HANDLE_VALUE, "external owner fixture could not lock");
    const bool accepted = start({fixture.directory, Role::Agent});
    CloseHandle(lock);
#else
    const int lock = open(lockPath.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    expect(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0, "external owner fixture could not lock");
    const bool accepted = start({fixture.directory, Role::Agent});
    close(lock);
#endif
    expect(!accepted && status().writeFailed, "second native owner accepted");
    stop();
    fixture.begin(Role::Agent);
    record(Event::ProcessStarted);
    stop();
    expect(!status().writeFailed && records(fixture.directory).size() == 1U, "ownership not released on stop");
}

// Real processes exercise the native ownership boundary, independent rotation,
// bounded saturation and reuse; threads would only hit the in-process singleton.
int diagnosticChild(const std::filesystem::path& parent, const std::string& id)
{
#ifdef _WIN32
    if (id == "crash") {
        if (!start({parent / "diagnostics", Role::Agent, 4096U, 4096U})) return 2;
        record(Event::ConnectionCommand, {{Field::Operation, 41U}});
        record(Event::RouteSwitchDecision, {{Field::Operation, 42U}});
        record(Event::RuntimeFailure, {{Field::Operation, 43U}});
        // The build host may preempt a single 200 ms attempt. Allow the
        // fixture to call the same bounded hook again before simulating exit.
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        while (!flushForCrash())
            if (std::chrono::steady_clock::now() >= deadline || status().writeFailed) return 3;
        ExitProcess(97U); // Simulate process loss after the crash hook, bypassing normal drain.
    }
#endif
    const bool active = start({parent / "diagnostics", Role::Client, 4096U});
    if (active) {
        for (unsigned index = 0; index < 300U; ++index)
            record(Event::SessionStateChanged, {{Field::Count, index}});
        stop();
        if (!start({parent / "diagnostics", Role::Client, 4096U})) return 2;
        record(Event::ProcessStarted, {{Field::Count, 299U}});
        if (!flushForCrash()) return 3;
    }
    { std::ofstream ready(parent / (id + ".ready")); ready << (active ? 1 : 0); }
    const auto deadline = std::chrono::steady_clock::now() + 30s;
    while (!std::filesystem::exists(parent / (id + ".release"))) {
        if (std::chrono::steady_clock::now() >= deadline) { stop(); return 4; }
        std::this_thread::sleep_for(5ms);
    }
    stop();
    return status().writeFailed == active ? 5 : 0;
}

class DiagnosticChild final {
public:
    DiagnosticChild(const std::filesystem::path& parent, std::string id) : parent_(parent), id_(std::move(id))
    {
#ifdef _WIN32
        std::wstring command = L"\"" + testExecutable.native() + L"\" --diagnostic-child \"" +
            parent.native() + L"\" " + std::wstring(id_.begin(), id_.end());
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        expect(CreateProcessW(testExecutable.c_str(), command.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process) != FALSE, "diagnostic child launch failed");
        CloseHandle(process.hThread);
        process_ = process.hProcess;
#else
        process_ = fork();
        expect(process_ >= 0, "diagnostic child fork failed");
        if (process_ == 0) {
            execl(testExecutable.c_str(), testExecutable.c_str(), "--diagnostic-child", parent.c_str(), id_.c_str(),
                static_cast<char*>(nullptr));
            _exit(127);
        }
#endif
    }
    DiagnosticChild(const DiagnosticChild&) = delete;
    DiagnosticChild& operator=(const DiagnosticChild&) = delete;
    ~DiagnosticChild() { if (!released_) { try { release(); } catch (...) {} } }
    bool ready() const
    {
        const auto path = parent_ / (id_ + ".ready");
        const auto deadline = std::chrono::steady_clock::now() + 10s;
        while (!std::filesystem::exists(path)) {
            expect(std::chrono::steady_clock::now() < deadline, "diagnostic child readiness timed out");
            std::this_thread::sleep_for(5ms);
        }
        // Publication creates the file before the one-byte write completes.
        for (;;) {
            std::ifstream input(path);
            int value = -1;
            if (input >> value) return value == 1;
            expect(std::chrono::steady_clock::now() < deadline, "diagnostic child readiness empty");
            std::this_thread::sleep_for(5ms);
        }
    }
    void release()
    {
        { std::ofstream signal(parent_ / (id_ + ".release")); signal << 1; }
#ifdef _WIN32
        expect(WaitForSingleObject(process_, 10000U) == WAIT_OBJECT_0, "diagnostic child exit timed out");
        DWORD code = 1U;
        const bool result = GetExitCodeProcess(process_, &code) != FALSE;
        CloseHandle(process_);
        released_ = true;
        expect(result && code == (id_ == "crash" ? 97U : 0U), "diagnostic child failed");
#else
        int status = 0;
        expect(waitpid(process_, &status, 0) == process_, "diagnostic child wait failed");
        released_ = true;
        expect(WIFEXITED(status) && WEXITSTATUS(status) == 0, "diagnostic child failed");
#endif
    }
private:
    std::filesystem::path parent_;
    std::string id_;
    bool released_{false};
#ifdef _WIN32
    HANDLE process_{nullptr};
#else
    pid_t process_{-1};
#endif
};

#ifdef _WIN32
void simulatedCrashRetainsLastStopAndFailoverDecisions()
{
    Fixture fixture;
    DiagnosticChild child(fixture.parent, "crash");
    child.release();
    const auto persisted = records(fixture.directory);
    expect(persisted.size() == 3U, "simulated crash lost an admitted diagnostic line");
    std::set<unsigned> operations;
    for (const auto& entry : persisted) {
        const auto operation = entry.at("fields").at("operation").get<unsigned>();
        operations.insert(operation);
        expect((operation == 41U && entry.at("event") == "connection_command") ||
            (operation == 42U && entry.at("event") == "route_switch_decision") ||
            (operation == 43U && entry.at("event") == "runtime_failure"),
            "simulated crash lost the Stop or failover decision context");
    }
    expect(operations == std::set<unsigned>{41U, 42U, 43U}, "simulated crash recovered incomplete decisions");
}
#endif

void concurrentClientsKeepIndependentBoundedHistory()
{
    Fixture fixture;
    fixture.begin(Role::Client, 4096U);
    for (unsigned index = 0; index < 300U; ++index)
        record(Event::SessionStateChanged, {{Field::Count, index}});
    stop();
    fixture.begin(Role::Client, 4096U);
    DiagnosticChild first(fixture.parent, "1");
    expect(first.ready(), "concurrent GUI/CLI diagnostic sink was disabled by another client");
    DiagnosticChild second(fixture.parent, "2");
    expect(second.ready(), "third concurrent client diagnostic sink was disabled");
    DiagnosticChild third(fixture.parent, "3");
    expect(third.ready(), "fourth concurrent client diagnostic sink was disabled");
    DiagnosticChild overflow(fixture.parent, "4");
    expect(!overflow.ready(), "client diagnostic file-set limit was exceeded");
    overflow.release();
    first.release();
    DiagnosticChild reused(fixture.parent, "5");
    expect(reused.ready(), "released client diagnostic slot could not be reused");
    reused.release();
    second.release();
    third.release();
    stop();
    expect(!status().writeFailed && status().dropped == 0U, "parent logger was damaged by concurrent clients");
    std::size_t logFiles = 0U, lockFiles = 0U;
    for (const auto& entry : std::filesystem::directory_iterator(fixture.directory)) {
        expect(entry.is_regular_file() && entry.file_size() <= 4096U, "multiprocess rotation exceeded file bound");
        if (entry.path().extension() == ".jsonl") {
            ++logFiles;
            expect(entry.path().filename().string().starts_with("diagnostic-"), "collector glob lost client file");
        } else ++lockFiles;
    }
    expect(logFiles == 16U && lockFiles == 4U, "multiprocess retention is not four bounded four-file sets");
    std::set<std::uint64_t> pids;
    for (const auto& entry : records(fixture.directory)) {
        validate(entry);
        pids.insert(entry.at("pid").get<std::uint64_t>());
    }
    expect(pids.size() >= 4U, "concurrent client evidence was overwritten or attributed to one process");
}

void oversizedExistingHistoryIsPreservedAndRejected()
{
    Fixture fixture;
    fixture.begin();
    record(Event::ProcessStarted);
    stop();
    const auto current = fixture.directory / "diagnostic-current.jsonl";
    std::filesystem::resize_file(current, 4097U);
    expect(!start({fixture.directory, Role::Client, 4096U}), "oversized existing log accepted");
    stop();
    expect(std::filesystem::file_size(current) == 4097U, "startup truncated existing log");
}
} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t* argv[])
#else
int main(int argc, char* argv[])
#endif
{
#ifdef _WIN32
    if (argc == 4 && std::wstring_view(argv[1]) == L"--diagnostic-child")
        return diagnosticChild(std::filesystem::path(argv[2]), std::filesystem::path(argv[3]).string());
#else
    if (argc == 4 && std::string_view(argv[1]) == "--diagnostic-child")
        return diagnosticChild(std::filesystem::path(argv[2]), argv[3]);
#endif
#ifdef _WIN32
    std::wstring executable(32768U, L'\0');
    const auto length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
    if (length == 0U || length >= executable.size()) return 2;
    executable.resize(length);
    testExecutable = executable;
#else
    testExecutable = std::filesystem::absolute(argv[0]);
#endif
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"fixed event and field allowlists", allNamesAreFixedAndInvalidEnumsAreEmpty},
        {"numeric-only schema and all enum mappings", schemaAllowlistAndMaximumNumericValues},
        {"correlated monotonic spans and context restoration", correlatedSpansUseMonotonicNumericFieldsAndRestoreContext},
        {"connect subspans keep ordinals and worker correlation", connectSubspansPreserveOrdinalsAndWorkerCorrelation},
        {"steady poll summaries preserve changed spans and safety events", steadyPollsCoalesceOnlyPhaseDetail},
        {"user log switch holds across restarts", userSwitchHoldsAcrossRestartsAndLeavesTheDiskAlone},
        {"erase deletes every log file and nothing else", eraseDeletesEveryLogFileAndNothingElse},
        {"erase keeps the user switch", eraseKeepsTheUserSwitch},
        {"stable LAN DNS polls produce a periodic summary", stableLanDnsPollsProduceOneMinuteSummary},
        {"crash flush drains without stopping", crashFlushDrainsWithoutStopping},
#ifdef _WIN32
        {"timed native flushes and prompt decision durability", nativeFlushesAreBatchedAndDecisionsArePrompt},
        {"simulated crash retains the last Stop and failover decisions", simulatedCrashRetainsLastStopAndFailoverDecisions},
#endif
        {"idle writer receives publication and shutdown notifications", idleWriterReceivesEventsAndStopsWithoutPolling},
        {"malformed enums counts duplicates and drop markers", malformedInputDropsWholeEvent},
        {"highest helper error field coexists with generic error", highestHelperErrorFieldCoexistsWithGenericError},
        {"bounded options and disabled calls", optionsAreBoundedAndDisabledCallsAreHarmless},
        {"restart preserves history and separates runs", restartPreservesHistoryAndSeparatesRuns},
        {"four-file bounded rotation", rotationKeepsExactlyBoundedFiles},
#ifdef _WIN32
        {"poll rotations preserve decision history across restart", pollRotationPreservesDecisionsAcrossRestart},
#endif
        {"busy agent retention preserves history and safety markers", agentRetentionPreservesBusyTraceAndSafetyMarkers},
        {"concurrent bounded producers and exact loss accounting", concurrentProducersAreBoundedAndDropsAreVisible},
        {"stop restart race", stopRestartRacesDoNotLeakIntoInvalidStorage},
        {"stop flushes last admitted malformed drops", stoppingFlushesAllAdmittedMalformedDrops},
        {"writer failure is observable", writerFailureIsObservableWithoutBlockingRecord},
#ifdef _WIN32
        {"rotation recovers after a reader releases its handle", rotationRecoversAfterSharingViolation},
        {"decision rotation retains the blocked tail", decisionRotationRetainsTheBlockedTail},
#endif
        {"unsafe directory syntax and missing parents", unsafePathsAreRejectedBeforeCreation},
#ifdef _WIN32
        {"all drive letters share pure syntax policy without W IO", everyDriveLetterUsesTheSamePurePathPolicy},
        {"actual native Unicode directory with C locale", unicodeNativeDirectoryWorksInTheCLocale},
#endif
        {"symlink reparse and hardlink rejection", symlinkAndHardlinkFilesAreRejected},
        {"private directory and file permissions", unsafeDirectoryAndFilePermissionsAreRejected},
        {"native exclusive ownership", nativeOwnershipLockIsExclusiveAndReusable},
        {"concurrent clients retain independent bounded diagnostics", concurrentClientsKeepIndependentBoundedHistory},
        {"oversized history preserved", oversizedExistingHistoryIsPreservedAndRejected},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { stop(); std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
