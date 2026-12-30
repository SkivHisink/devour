#include "agent/windows/WindowsUpdateLaunch.h"
#include "ClientOrchestrator.h"
#include "app/ResponsiveTunnelAgent.h"

#include "app/ClientAccounts.h"
#include "src/client_runtime/ClientKeyPool.h"
#include "app/OwnLocalNetworkController.h"
#include "app/ForeignVpnClassifier.h"
#include "agent/ProtocolDescriptor.h"
#include "agent/OpenVpnLanProfile.h"
#include "agent/LocalAgentContract.h"
#include "agent/linux/LinuxOwnerRelease.h"
#if defined(__linux__) && !defined(__ANDROID__)
#include "agent/linux/LinuxSystemBusAgentClient.h"
#endif
#include "agent/mobile/MobileVpnAgent.h"
#include "client/AccessKey.h"
#include "diagnostics/DiagnosticLog.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
#include <QVariantMap>
#include <QPointer>
#include <QSettings>
#include <QDir>
#include <QUuid>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <limits>
#include <map>
#include <ranges>
#include <unordered_set>
#include <utility>
#include <filesystem>
#include <span>
#include <stdexcept>
#include <thread>

#if defined(__ANDROID__)
#include <android/log.h>
#include <QJniEnvironment>
#include <QJniObject>
#endif

#ifdef _WIN32
#include "app/ClientBootstrapConfiguration.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "WindowsForeignVpnRouteSource.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2ipdef.h>
#include <Windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <ras.h>
#include <raserror.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <thread>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "rasapi32.lib")
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "app/OpenVpnAvailability.h"

namespace devour::app {

namespace {

using namespace std::chrono_literals;

// Only the Windows service issues protection generations that bind automatic
// reconnects. Linux/mobile session services have no ProtectionStatus at all
// (the base client returns an empty snapshot), so requiring a protection
// prefix there would leave every running session unadoptable forever.
#ifdef _WIN32
constexpr bool ProtectionAuthorityRequiredForAdoption = true;
#else
constexpr bool ProtectionAuthorityRequiredForAdoption = false;
#endif
constexpr auto DesktopConnectionIntentKey = "runtime/desktopConnectionIntent";
constexpr auto ServiceReconnectPendingCode = "service_reconnect_pending";
constexpr auto DesktopOwnerStopPendingKey = "runtime/desktopOwnerStopPending";
constexpr auto DesktopOwnerStopAccepted = "cleanup_accepted";
constexpr auto DesktopOwnerStopAcknowledged = "stop_acknowledged";
#if defined(__linux__) && !defined(__ANDROID__)
constexpr auto LinuxDesktopStopSerialKey = "runtime/linuxDesktopStopSerial";
constexpr auto LinuxDesktopConfirmedStopSerialKey = "runtime/linuxDesktopConfirmedStopSerial";
#endif
// Three generation-bound exchanges (500 ms status + 1500 ms release),
// two 250 ms stale-generation waits and 500 ms for local dispatch.
constexpr auto DesktopOwnerStopExchangeBudget = 7s;
constexpr auto DesktopOwnerStopReplyMargin = 250ms;
constexpr int ConnectionIntentRetryIntervalMs = 2000;

template <typename Result, typename Completion>
void dispatchBoundedAgentWork(QObject* context, std::function<Result()> work,
    std::chrono::steady_clock::time_point deadline, Completion completion)
{
    std::packaged_task<Result()> task(std::move(work));
    auto result = std::make_shared<std::future<Result>>(task.get_future());
    try { std::thread(std::move(task)).detach(); }
    catch (...) { completion(Result{}); return; }
    auto* timer = new QTimer(context);
    timer->setTimerType(Qt::PreciseTimer);
    QObject::connect(timer, &QTimer::timeout, context, [timer, result, deadline, completion = std::move(completion)] {
        const bool ready = result->wait_for(0ms) == std::future_status::ready;
        if (!ready && std::chrono::steady_clock::now() < deadline) return;
        timer->stop();
        timer->deleteLater();
        Result outcome{};
        if (ready) {
            try { outcome = result->get(); } catch (...) {}
        }
        completion(std::move(outcome));
    });
    timer->start(10);
}

// The Linux desktop agent keeps no session journal: a restarted agent only
// cleans up its predecessor's engines and then reports a clean Disconnected
// with no selection. Nothing will restore that session, so during recovery
// this answer ends it with an owner Stop. Windows and mobile services restore
// from their own journals and keep the existing behaviour.
#if defined(__linux__) && !defined(__ANDROID__)
constexpr bool CleanDisconnectEndsServiceRecovery = true;
#else
constexpr bool CleanDisconnectEndsServiceRecovery = false;
#endif

// Fixed reasons only: no profile, identity, endpoint or credential values.
void traceConnectCommand(const unsigned result, const char* const reason) noexcept
{
#if defined(__ANDROID__)
    __android_log_print(result == 0U ? ANDROID_LOG_INFO : ANDROID_LOG_WARN,
        "DevourVpn", "code=450 event=connect_command result=%u reason=%s", result, reason);
#else
    // Same fixed line on desktop stderr (CLI output, Linux journal), so an
    // early Start refusal is not silent outside Android.
    if (result != 0U) {
        std::fprintf(stderr, "code=450 event=connect_command result=%u reason=%s\n", result, reason);
    }
#endif
}

[[nodiscard]] QString toQString(const std::string& value)
{
    return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
}

[[nodiscard]] bool isEgressDiagnosticError(const QString& code)
{
    return code == QStringLiteral("egress_probe_failed") ||
        code.startsWith(QStringLiteral("xray_probe_"));
}

[[nodiscard]] bool isSplitPolicyAdmissionError(const QString& code)
{
    return code == QStringLiteral("split_policy_invalid") ||
        code == QStringLiteral("application_split_protocol_unavailable") ||
        code == QStringLiteral("application_split_amneziawg_unsupported") ||
        code == QStringLiteral("routing_rule_network_unsupported");
}

[[nodiscard]] bool homeErrorNeedsFreshAdmission(const QString& code)
{
    // A promoted reserve never repeats these machine-wide admission checks.
    return code == QStringLiteral("foreign_vpn_transport_unsupported") ||
        code == QStringLiteral("foreign_vpn_transport_untrusted") ||
        code == QStringLiteral("foreign_vpn_inventory_unavailable") ||
        code == QStringLiteral("direct_lan_choice_unavailable") ||
        code == QStringLiteral("direct_lan_snapshot_unavailable") ||
        code == QStringLiteral("cleanup_required") || code == QStringLiteral("cleanup_failure") ||
        code == QStringLiteral("recovery_required") || code == QStringLiteral("recovery_failure") ||
        code == QStringLiteral("journal_failure") || code == QStringLiteral("userspace_retirement_debt") ||
        code == QStringLiteral("clock_untrusted") || code == QStringLiteral("network_guard_failure") ||
        code.startsWith(QStringLiteral("protection_"));
}

[[nodiscard]] bool internetReleaseProven(const agent::ProtectionSnapshot& snapshot)
{
    using Error = agent::protection::ProtectionError;
    const bool cleanupDebt = snapshot.error == Error::CleanupRequired || snapshot.error == Error::DurableWriteRequired;
    const bool open = snapshot.observed == agent::ProtectionObservation::Open ||
        snapshot.observed == agent::ProtectionObservation::Absent ||
        (snapshot.mode == agent::protection::ProtectionMode::NoBlocking &&
         snapshot.observed == agent::ProtectionObservation::Unknown);
    return snapshot.available && agent::validProtectionSnapshot(snapshot) &&
        (snapshot.error == Error::None || cleanupDebt) &&
        snapshot.phase == agent::protection::ProtectionPhase::IdleOpen && open && !snapshot.lanRestoreRequired;
}

[[nodiscard]] bool newerObservedOwnerStop(const agent::ProtectionSnapshot& snapshot,
    const agent::protection::Generation& baseline)
{
    return agent::validProtectionSnapshot(snapshot) && snapshot.lastOwnerStop &&
        snapshot.lastOwnerStop->machineSessionId == baseline.machineSessionId &&
        snapshot.lastOwnerStop->value > baseline.value;
}

[[nodiscard]] bool newerObservedServiceOpening(const agent::ProtectionSnapshot& snapshot,
    const agent::protection::Generation& baseline)
{
    return internetReleaseProven(snapshot) &&
        (snapshot.observed == agent::ProtectionObservation::Open ||
            snapshot.observed == agent::ProtectionObservation::Absent) &&
        snapshot.generation.machineSessionId == baseline.machineSessionId &&
        snapshot.generation.value > baseline.value;
}

[[nodiscard]] std::string_view publicProtocolCode(
    const std::string_view executableCode) noexcept
{
    if (const agent::ProtocolDescriptor* const descriptor =
            agent::findProtocolDescriptor(executableCode);
        descriptor != nullptr) {
        return descriptor->publicCatalogCode;
    }
    // Prototype fixtures predate the executable protocol registry. Keeping
    // this one display-only alias lets the demo exercise the same hard-pin UI
    // without admitting a noncanonical code to a production profile.
    return executableCode == "WireGuard" ? std::string_view{"wireguard"}
                                           : std::string_view{};
}

[[nodiscard]] bool samePlan(
    const std::vector<failover::Candidate>& left,
    const std::vector<failover::Candidate>& right,
    const failover::FailoverPolicy& leftPolicy,
    const failover::FailoverPolicy& rightPolicy)
{
    return std::ranges::equal(
               left, right,
               [](const auto& first, const auto& second) {
                   return first.id == second.id &&
                       first.entryCode == second.entryCode &&
                       first.protocol == second.protocol &&
                       first.priority == second.priority;
               }) &&
        leftPolicy.failureThreshold == rightPolicy.failureThreshold &&
        leftPolicy.connectGrace == rightPolicy.connectGrace &&
        leftPolicy.candidateCooldown == rightPolicy.candidateCooldown &&
        leftPolicy.minimumDwell == rightPolicy.minimumDwell &&
        leftPolicy.maxAutomaticSwitches == rightPolicy.maxAutomaticSwitches &&
        leftPolicy.switchWindow == rightPolicy.switchWindow &&
        leftPolicy.postOnlineRxStallTimeout == rightPolicy.postOnlineRxStallTimeout &&
        leftPolicy.postOnlineRxStallMinGrowthSamples == rightPolicy.postOnlineRxStallMinGrowthSamples &&
        leftPolicy.postOnlineRxStallMinTxBytes == rightPolicy.postOnlineRxStallMinTxBytes &&
        leftPolicy.postOnlineRxStallMinTxDelta == rightPolicy.postOnlineRxStallMinTxDelta &&
        leftPolicy.postOnlineRxStallMaxSampleGap == rightPolicy.postOnlineRxStallMaxSampleGap &&
        leftPolicy.postOnlineRxStallMaxDemandGap == rightPolicy.postOnlineRxStallMaxDemandGap &&
        leftPolicy.preemptToPrimary == rightPolicy.preemptToPrimary;
}

// No profile bytes enter QString, diagnostics or persistent UI storage. Each
// read opens the explicitly selected file, verifies the same handle, and reads
// directly into a bounded zeroing buffer on the LAN worker.
struct OpenVpnLanFileResult {
    profile::SecretBytes bytes;
    std::string error;
};

[[nodiscard]] OpenVpnLanFileResult readOpenVpnLanFile(const QUrl& url)
{
    if (!url.isLocalFile() || !url.host().isEmpty() || url.hasQuery() ||
        url.hasFragment() || !url.userInfo().isEmpty()) {
        return {{}, "unsafe_path"};
    }
    const auto text = url.toLocalFile();
    if (text.isEmpty() || text.size() > 32767 || text.contains(QChar::Null)) {
        return {{}, "unsafe_path"};
    }
#ifdef _WIN32
    const std::filesystem::path path(text.toStdWString());
#else
    const std::filesystem::path path(text.toStdString());
#endif
    if (!path.is_absolute() || path.filename().empty() || path != path.lexically_normal()) {
        return {{}, "unsafe_path"};
    }
    std::size_t expectedSize = 0;
#ifdef _WIN32
    const auto native = path.native();
    if (native.starts_with(L"\\\\") || native.starts_with(L"//") ||
        native.find(L':', 2U) != std::wstring::npos) {
        return {{}, "unsafe_path"};
    }
    const HANDLE handle = CreateFileW(native.c_str(), GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (handle == INVALID_HANDLE_VALUE) return {{}, "read_failure"};
    struct Close { HANDLE handle; ~Close() { CloseHandle(handle); } } close{handle};
    BY_HANDLE_FILE_INFORMATION information{};
    if (GetFileType(handle) != FILE_TYPE_DISK ||
        !GetFileInformationByHandle(handle, &information) ||
        (information.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        return {{}, "unsafe_path"};
    }
    const DWORD finalLength = GetFinalPathNameByHandleW(handle, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (finalLength == 0 || finalLength > 32767U) return {{}, "unsafe_path"};
    std::wstring finalPath(finalLength + 1U, L'\0');
    const DWORD finalWritten = GetFinalPathNameByHandleW(handle, finalPath.data(),
        static_cast<DWORD>(finalPath.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (finalWritten == 0 || finalWritten >= finalPath.size()) return {{}, "unsafe_path"};
    finalPath.resize(finalWritten);
    if (!finalPath.starts_with(L"\\\\?\\")) return {{}, "unsafe_path"};
    const auto resolved = QDir::fromNativeSeparators(QString::fromStdWString(finalPath.substr(4U)));
    if (resolved.compare(QDir::fromNativeSeparators(text), Qt::CaseInsensitive) != 0) {
        // Reject parent junction/symlink traversal as well as the final reparse
        // point, after opening: a path swap cannot redirect the bytes we read.
        return {{}, "unsafe_path"};
    }
    if (information.nFileSizeHigh != 0 ||
        information.nFileSizeLow > agent::MaximumOpenVpnLanProfileBytes) {
        return {{}, "profile_too_large"};
    }
    expectedSize = information.nFileSizeLow;
#else
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (descriptor < 0) return {{}, errno == ELOOP ? "unsafe_path" : "read_failure"};
    struct Close { int descriptor; ~Close() { ::close(descriptor); } } close{descriptor};
    struct stat information{};
    if (fstat(descriptor, &information) != 0 || !S_ISREG(information.st_mode)) {
        return {{}, "unsafe_path"};
    }
    if (information.st_size < 0 || static_cast<std::uintmax_t>(information.st_size) >
        agent::MaximumOpenVpnLanProfileBytes) return {{}, "profile_too_large"};
    expectedSize = static_cast<std::size_t>(information.st_size);
#endif
    if (expectedSize == 0) return {{}, "empty_profile"};
    std::vector<std::uint8_t> bytes(expectedSize + 1U);
    struct Wipe {
        std::vector<std::uint8_t>& bytes;
        ~Wipe() { profile::secureWipe(bytes); }
    } wipe{bytes};
    std::size_t readSize = 0;
    for (;;) {
        if (readSize == bytes.size()) return {{}, "read_failure"};
#ifdef _WIN32
        DWORD count = 0;
        if (!ReadFile(handle, bytes.data() + readSize,
                static_cast<DWORD>(bytes.size() - readSize), &count, nullptr)) {
            return {{}, "read_failure"};
        }
#else
        const auto count = ::read(descriptor, bytes.data() + readSize, bytes.size() - readSize);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return {{}, "read_failure"};
#endif
        if (count == 0) break;
        readSize += static_cast<std::size_t>(count);
    }
    if (readSize != expectedSize) return {{}, "read_failure"};
    bytes.resize(readSize);
    return {profile::SecretBytes(std::move(bytes)), {}};
}

[[nodiscard]] QString safeOpenVpnLanError(const agent::OpenVpnLanStatus& status)
{
    if (status.error == agent::LocalAgentError::None) return QStringLiteral("none");
    if (!status.errorCode.empty() && agent::isSafeOpenVpnLanErrorCode(status.errorCode)) {
        return toQString(status.errorCode);
    }
    // Only fixed reviewed codes are exposed to QML. Never display a transport
    // exception or arbitrary backend error string (it could contain credentials).
    static constexpr std::string_view safeCodes[]{"unsafe_path", "read_failure", "lan_state_conflict"};
    for (const auto code : safeCodes) {
        if (status.errorCode == code) {
            return QString::fromLatin1(code.data(), static_cast<qsizetype>(code.size()));
        }
    }
    if (status.error == agent::LocalAgentError::Unavailable ||
        status.error == agent::LocalAgentError::CapabilityUnavailable) return QStringLiteral("unavailable");
    if (status.error == agent::LocalAgentError::AuthenticationRequired) return QStringLiteral("authentication_required");
    if (status.error == agent::LocalAgentError::ProtocolVersionMismatch) return QStringLiteral("protocol_mismatch");
    return QStringLiteral("agent_rejected");
}

[[nodiscard]] const char* standbyStateName(
    const failover::StandbyState state) noexcept
{
    switch (state) {
    case failover::StandbyState::Unsupported:
        return "Unsupported";
    case failover::StandbyState::Unavailable:
        return "Unavailable";
    case failover::StandbyState::Preparing:
        return "Preparing";
    case failover::StandbyState::Ready:
        return "Ready";
    case failover::StandbyState::Promoting:
        return "Promoting";
    case failover::StandbyState::Failed:
        return "Failed";
    }
    return "Unsupported";
}

[[nodiscard]] const char* standbyUnavailableReasonCode(
    const failover::StandbyUnavailableReason reason) noexcept
{
    switch (reason) {
    case failover::StandbyUnavailableReason::None:
        return "";
    case failover::StandbyUnavailableReason::AgentUnsupported:
        return "agent_unsupported";
    case failover::StandbyUnavailableReason::InsufficientCapacity:
        return "insufficient_capacity";
    case failover::StandbyUnavailableReason::ActiveCandidateUnknown:
        return "active_candidate_unknown";
    case failover::StandbyUnavailableReason::ActiveFaultDomainMissing:
        return "active_fault_domain_missing";
    case failover::StandbyUnavailableReason::NoEligibleCandidate:
        return "no_eligible_candidate";
    case failover::StandbyUnavailableReason::NoDifferentEntry:
        return "no_different_entry";
    case failover::StandbyUnavailableReason::NoDifferentFaultDomain:
        return "no_different_fault_domain";
    case failover::StandbyUnavailableReason::ActiveAwgStandbyUnsupported:
        return "active_awg_standby_unsupported";
    case failover::StandbyUnavailableReason::CandidateInCooldown:
        return "candidate_in_cooldown";
    case failover::StandbyUnavailableReason::PrepareFailed:
        return "prepare_failed";
    case failover::StandbyUnavailableReason::StandbyUnhealthy:
        return "standby_unhealthy";
    case failover::StandbyUnavailableReason::PromotionFailed:
        return "promotion_failed";
    case failover::StandbyUnavailableReason::AgentUnanswered:
        return "agent_unanswered";
    }
    return "agent_unsupported";
}

} // namespace

// The worker owns only this mailbox and its client factory, never this
// controller or its core. Shutdown/reset can discard the mailbox immediately;
// an in-flight bounded read may finish without publishing into another request.
struct ClientOrchestrator::ReleaseObservationState {
    std::atomic<bool> finished{false};
    std::atomic<bool> canceled{false};
    bool reconnect{false};
    quint64 context{0U};
    std::uint64_t request{0U}, splitGeneration{0U}, coreEpoch{0U};
    agent::protection::Generation expected, observed;
    agent::ProtectionSnapshot snapshot;
    diagnostics::RequestTrace trace;
    diagnostics::SpanClock::time_point dispatched{diagnostics::SpanClock::now()};
};

class ClientOrchestrator::OpenVpnLanWorker final : public QObject {
public:
    explicit OpenVpnLanWorker(OpenVpnLanClientFactory factory) : factory_(std::move(factory)) {}

    [[nodiscard]] agent::OpenVpnLanStatus run(const OpenVpnLanOperation operation,
        const QUrl& file, const QString& routes, const QString& serverNameOverride)
    {
        try {
            if (!client_) client_ = factory_();
            if (!client_) return {};
            if (operation == OpenVpnLanOperation::Status) return client_->openVpnLanStatus();
            const auto suffix = QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
            if (operation == OpenVpnLanOperation::Disconnect) {
                return client_->disconnectOpenVpnLan("openvpn-lan-disconnect:" + suffix);
            }
            if (operation == OpenVpnLanOperation::ReleaseProtection) {
                return client_->releaseOpenVpnLanProtection("openvpn-lan-release-protection:" + suffix);
            }
            // Reconcile immediately before reading any secret. A stale UI state
            // cannot replace an already-connected or protected LAN session.
            auto current = client_->openVpnLanStatus();
            if (current.error != agent::LocalAgentError::None || !current.available) return current;
            if (current.connected || current.cleanupRequired) {
                current.error = agent::LocalAgentError::Rejected;
                current.errorCode = "lan_state_conflict";
                return current;
            }
            auto input = readOpenVpnLanFile(file);
            if (!input.error.empty()) {
                current.error = agent::LocalAgentError::InvalidRequest;
                current.errorCode = std::move(input.error);
                return current;
            }
            return client_->connectOpenVpnLan({
                .profile = std::move(input.bytes),
                .routesText = routes.toStdString(),
                .serverNameOverride = serverNameOverride.toStdString(),
            }, "openvpn-lan-connect:" + suffix);
        } catch (...) {
            return {}; // Do not expose exception text, even in diagnostics.
        }
    }

private:
    OpenVpnLanClientFactory factory_;
    std::unique_ptr<agent::ILocalAgentClient> client_;
};

ClientOrchestrator::ClientOrchestrator(QObject* parent)
    : ClientOrchestrator(
          defaultPrototypeCandidates(),
          defaultPrototypePolicy(),
          {},
          {},
          {},
          parent)
{
}

ClientOrchestrator::ClientOrchestrator(
    ClientLifecycleRuntimeFactory lifecycleFactory,
    QObject* parent)
    : ClientOrchestrator(
          defaultPrototypeCandidates(),
          defaultPrototypePolicy(),
          std::move(lifecycleFactory),
          {},
          {},
          parent)
{
}

ClientOrchestrator::ClientOrchestrator(
    ClientLifecycleRuntimeFactory lifecycleFactory,
    LocalAgentVpnAgentFactory vpnAgentFactory,
    QObject* parent)
    : ClientOrchestrator(
          defaultPrototypeCandidates(),
          defaultPrototypePolicy(),
          std::move(lifecycleFactory),
          std::move(vpnAgentFactory),
          {},
          parent)
{
}

ClientOrchestrator::ClientOrchestrator(
    ClientLifecycleRuntimeFactory lifecycleFactory,
    LocalAgentVpnAgentFactory vpnAgentFactory,
    FailoverPersistenceRuntimeFactory
        failoverPersistenceFactory,
    QObject* parent)
    : ClientOrchestrator(
          defaultPrototypeCandidates(),
          defaultPrototypePolicy(),
          std::move(lifecycleFactory),
          std::move(vpnAgentFactory),
          std::move(failoverPersistenceFactory),
          CatalogRefreshSchedule{},
          {},
          parent)
{
}

ClientOrchestrator::ClientOrchestrator(
    ClientLifecycleRuntimeFactory lifecycleFactory,
    LocalAgentVpnAgentFactory vpnAgentFactory,
    FailoverPersistenceRuntimeFactory
        failoverPersistenceFactory,
    CatalogRefreshSchedule catalogSchedule,
    CatalogRefreshJitterSource catalogJitterSource,
    QObject* parent)
    : ClientOrchestrator(
          defaultPrototypeCandidates(),
          defaultPrototypePolicy(),
          std::move(lifecycleFactory),
          std::move(vpnAgentFactory),
          std::move(failoverPersistenceFactory),
          catalogSchedule,
          std::move(catalogJitterSource),
          parent)
{
}

ClientOrchestrator::ClientOrchestrator(
    std::vector<failover::Candidate> candidates,
    failover::FailoverPolicy policy,
    QObject* parent)
    : ClientOrchestrator(
          std::move(candidates),
          policy,
          {},
          {},
          {},
          parent)
{
}

ClientOrchestrator::ClientOrchestrator(
    std::vector<failover::Candidate> candidates,
    failover::FailoverPolicy policy,
    ClientLifecycleRuntimeFactory lifecycleFactory,
    LocalAgentVpnAgentFactory vpnAgentFactory,
    FailoverPersistenceRuntimeFactory
        failoverPersistenceFactory,
    QObject* parent)
    : ClientOrchestrator(
          std::move(candidates),
          policy,
          std::move(lifecycleFactory),
          std::move(vpnAgentFactory),
          std::move(failoverPersistenceFactory),
          CatalogRefreshSchedule{},
          {},
          parent)
{
}

ClientOrchestrator::ClientOrchestrator(
    std::vector<failover::Candidate> candidates,
    failover::FailoverPolicy policy,
    ClientLifecycleRuntimeFactory lifecycleFactory,
    LocalAgentVpnAgentFactory vpnAgentFactory,
    FailoverPersistenceRuntimeFactory
        failoverPersistenceFactory,
    CatalogRefreshSchedule catalogSchedule,
    CatalogRefreshJitterSource catalogJitterSource,
    QObject* parent)
    : QObject(parent)
    , candidates_(std::move(candidates))
    , policy_(policy)
#if DEVOUR_ENABLE_DEMO_MODE
    , activeAgent_(&fakeAgent_)
#else
    , activeAgent_(&unavailableAgent_)
#endif
    , vpnAgentFactory_(std::move(vpnAgentFactory))
    , failoverPersistenceFactory_(
          std::move(failoverPersistenceFactory))
    , awaitingConfiguredAgent_(
          !demoMode() || static_cast<bool>(vpnAgentFactory_) ||
          static_cast<bool>(
              failoverPersistenceFactory_))
{
    (void)detail::responsiveWorkers();
    releaseObservationTimer_.setInterval(10);
    connect(&releaseObservationTimer_, &QTimer::timeout,
        this, &ClientOrchestrator::consumeReleaseObservation);
    connect(this, &ClientOrchestrator::connectionChanged,
        this, &ClientOrchestrator::presentationChanged);
    connect(this, &ClientOrchestrator::clientLifecycleChanged,
        this, &ClientOrchestrator::clientAccountsChanged);
    connect(this, &ClientOrchestrator::clientLifecycleChanged,
        this, &ClientOrchestrator::clientProfileReadyChanged);
    connect(this, &ClientOrchestrator::homeActionErrorChanged,
        this, &ClientOrchestrator::homeActionTextChanged);
    connect(this, &ClientOrchestrator::routeDataChanged,
        this, &ClientOrchestrator::unavailableProtocolMessagesChanged);
    // The validated route changes with the profile, the source, entry and
    // exit constraints; each of those publishes one of these.
    connect(this, &ClientOrchestrator::routeDataChanged,
        this, &ClientOrchestrator::routeValidationContextChanged);
    connect(this, &ClientOrchestrator::connectionChanged,
        this, &ClientOrchestrator::routeValidationContextChanged);
    connect(this, &ClientOrchestrator::keyPoolChanged,
        this, &ClientOrchestrator::routeValidationContextChanged);
    clientLifecycle_ = std::make_unique<ClientLifecycleController>(
        std::move(lifecycleFactory),
        catalogSchedule,
        std::move(catalogJitterSource),
        this);
    connect(
        clientLifecycle_.get(),
        &ClientLifecycleController::changed,
        this,
        &ClientOrchestrator::
            handleClientLifecycleChange);
    connect(clientLifecycle_.get(), &ClientLifecycleController::activationFinished,
        this, &ClientOrchestrator::setHomeActionError);
    // Publish exit loading state without recomposing the active profile.
    connect(clientLifecycle_.get(), &ClientLifecycleController::exitsRefreshChanged,
        this, &ClientOrchestrator::clientLifecycleChanged, Qt::QueuedConnection);
    connect(clientLifecycle_.get(), &ClientLifecycleController::exitSwitchProgressChanged,
        this, &ClientOrchestrator::exitSwitchProgressChanged);
    connect(clientLifecycle_.get(), &ClientLifecycleController::bootstrapFinished, this, [this] {
        lifecycleBootstrapFinished_ = true;
        startServiceSessionDiscovery();
    });
    serviceDiscoveryTimer_.setInterval(2500);
    connect(&serviceDiscoveryTimer_, &QTimer::timeout, this, &ClientOrchestrator::refreshServiceSession);
    configureClientMetadata();
    configureClientSubscription();
    configureDiagnosticsController();
    configureProtectionController();
    updateController_ = std::make_unique<ClientUpdateController>(this);
    configureUpdateDiscovery();
    windowsUsersController_ = std::make_unique<WindowsUsersController>(nullptr,this);
    healthTimer_.setInterval(1000);
    healthTimer_.setTimerType(Qt::PreciseTimer);
    lifecycleChangeTimer_.setSingleShot(true);
    lifecycleChangeTimer_.setInterval(300);
    splitTunnelUpdateTimer_.setSingleShot(true);
    splitTunnelUpdateTimer_.setInterval(750);
    connect(&splitTunnelUpdateTimer_, &QTimer::timeout, this, &ClientOrchestrator::applySplitTunnelPolicyUpdate);
    connect(&lifecycleChangeTimer_, &QTimer::timeout, this, &ClientOrchestrator::handleClientLifecycleChange);
    connect(
        &healthTimer_,
        &QTimer::timeout,
        this,
        &ClientOrchestrator::pollHealth);
    connectionIntentRetryTimer_.setInterval(ConnectionIntentRetryIntervalMs);
    connectionIntentRetryTimer_.setSingleShot(true);
    connect(&connectionIntentRetryTimer_, &QTimer::timeout, this, &ClientOrchestrator::retryConnectionIntent);
    networkChangeTimer_.setInterval(250);
    connect(
        &networkChangeTimer_,
        &QTimer::timeout,
        this,
        &ClientOrchestrator::pollNetworkChanges);
    networkEventRetryTimer_.setSingleShot(true);
    connect(&networkEventRetryTimer_, &QTimer::timeout, this, &ClientOrchestrator::drainNetworkEvent);
    pendingCommandTimer_.setSingleShot(true);
    pendingCommandTimer_.setInterval(50);
    connect(
        &pendingCommandTimer_,
        &QTimer::timeout,
        this,
        &ClientOrchestrator::runPendingCommand);
    cancellationRetryTimer_.setInterval(250);
    ownLocalNetworkRestageTimer_.setInterval(100);
    ownLocalNetworkRestageTimer_.setSingleShot(true);
    connect(&ownLocalNetworkRestageTimer_,&QTimer::timeout,this,&ClientOrchestrator::restageOwnLocalNetwork);
    connect(this,&ClientOrchestrator::connectionChanged,this,&ClientOrchestrator::synchronizeOwnLocalNetwork);
    connect(&cancellationRetryTimer_, &QTimer::timeout, this, [this] {
        if (pendingCommand_ != PendingCommand::Stop || !agentCallInFlight()) {
            cancellationRetryTimer_.stop();
            return;
        }
        (void)requestServiceOwnerStop();
        cancelPendingServiceConnect();
    });
#if !defined(Q_OS_IOS)
    lastDiagnosticsState_ = diagnosticsState();
    diagnosticsTimer_.setInterval(2000);
    connect(&diagnosticsTimer_, &QTimer::timeout, this, [this] {
        const auto observed = diagnosticsState();
        if (observed != lastDiagnosticsState_) {
            lastDiagnosticsState_ = observed;
            emit diagnosticsChanged();
        }
    });
    diagnosticsTimer_.start();
#endif
    rebuildCore();
}

ClientOrchestrator::~ClientOrchestrator()
{
    drainReleaseObservations();
    if (failoverPersistenceRuntime_ && failoverPersistenceRuntime_->networkChangeMonitor)
        failoverPersistenceRuntime_->networkChangeMonitor->setEventCallback({});
    openVpnLanTimer_.stop();
    // Closing the UI does not disconnect either service-owned tunnel. Only
    // finish the bounded in-flight IPC; the worker owns and destroys its client.
    if (openVpnLanThread_.isRunning()) {
        openVpnLanThread_.quit();
        openVpnLanThread_.wait();
    }
    openVpnLanWorker_ = nullptr;
}

QObject* ClientOrchestrator::keyPool() const noexcept
{
    return keyPool_;
}

QString ClientOrchestrator::selectedPoolProtocol() const
{
    if (!keyPool_) return {};
    const auto selected = keyPool_->protocolForKey(
        pendingPoolKeyId_.isEmpty() ? selectedPoolKeyId_ : pendingPoolKeyId_);
    if (!selected.isEmpty()) return selected;
    // A newly imported key has no connection binding yet. This only exposes
    // the editor; agent admission still checks every actual candidate.
    for (const auto& value : keyPool_->keys()) {
        const auto protocol = value.toMap().value(QStringLiteral("protocol")).toString();
        if (agent::applicationSplitTunnelProtocolSupported(protocol.toStdString())) return protocol;
    }
    return {};
}

QString ClientOrchestrator::applicationRoutingProtocol() const
{
    const auto poolProtocol = [this] {
        const auto selected = selectedPoolProtocol();
        if (!selected.isEmpty() || !keyPool_) return selected;
        for (const auto& key : keyPool_->keys()) {
            if (key.toMap().value(QStringLiteral("protocol")).toString() == QStringLiteral("wg_adaptive"))
                return QStringLiteral("wg_adaptive");
        }
        return QString{};
    };
    if (poolSourceActive_) return poolProtocol();
    if (!managedProtocolPin_.isEmpty()) return managedProtocolPin_;
    if (const auto active = activeProtocol(); !active.isEmpty()) return active;
    std::unordered_set<std::string> eligible;
    QString error;
    if (!eligibleCandidateIdsForConstraints({}, eligible, error)) return poolProtocol();
    QString fallback;
    for (const auto& candidate : candidates_) {
        if (!eligible.contains(candidate.id) ||
            !agent::applicationSplitTunnelProtocolSupported(candidate.protocol, true)) continue;
        if (candidate.protocol == "wg_adaptive") return QStringLiteral("wg_adaptive");
        if (fallback.isEmpty()) fallback = QString::fromStdString(candidate.protocol);
    }
    return fallback.isEmpty() ? poolProtocol() : fallback;
}

void ClientOrchestrator::setAwaitingConfiguredAgent(const bool awaiting)
{
    if (awaitingConfiguredAgent_ == awaiting) return;
    awaitingConfiguredAgent_ = awaiting;
    emit clientProfileReadyChanged();
}

void ClientOrchestrator::setPoolSourceActive(const bool active)
{
    if (poolSourceActive_ == active) return;
    poolSourceActive_ = active;
    emit clientProfileReadyChanged();
    if (deferredExitNotice_) emit homeActionErrorChanged();
}



void ClientOrchestrator::setKeyPool(ClientKeyPool* pool)
{
    // The composition installs one pool before publishing the controller to QML.
    if (keyPool_ || poolSourceActive_ || poolConnectionPending()) return;
    keyPool_ = pool;
    if (keyPool_) {
        ownLocalNetworks_=std::make_unique<OwnLocalNetworkController>(keyPool_->localNetworkOptions(),this);
        connect(ownLocalNetworks_.get(),&OwnLocalNetworkController::rosterAuthenticated,
            this,&ClientOrchestrator::applyOwnLocalNetworkRoster);
        connect(keyPool_,&ClientKeyPool::localNetworkLeaseRenewed,this,[this](const QString& keyId,quint64 revision,bool success) {
            if (!poolSourceActive_ || !ownLocalNetworks_ || keyId!=selectedPoolKeyId_ || !configuredProfile_ ||
                configuredProfile_->manifestVersion!=revision) return;
            ownLocalNetworks_->routesApplied(success);
            if (!success) rejectOwnLocalNetworkRoutes();
        });
        connect(keyPool_, &ClientKeyPool::changed, this, [this] {
            emit keyPoolChanged();
            emit routeDataChanged();
        });
        connect(keyPool_, &ClientKeyPool::connectionReady,
            this, &ClientOrchestrator::acceptPoolConnection);
        connect(keyPool_, &ClientKeyPool::stageFailed,
            this, &ClientOrchestrator::failPoolConnection);
        connect(keyPool_, &QObject::destroyed, this, [this] {
            keyPool_ = nullptr;
            emit keyPoolChanged();
        });
    }
    emit keyPoolChanged();
    synchronizeOwnLocalNetwork();
}

void ClientOrchestrator::synchronizeOwnLocalNetwork()
{
    if (!localNetworks_) return;
    const bool own=poolSourceActive_ || poolConnectionPending();
    const auto key=poolConnectionPending()?pendingPoolKeyId_:selectedPoolKeyId_;
    const auto metadata=keyPool_?keyPool_->metadataForKey(key):std::nullopt;
    QString label=metadata?QString::fromStdString(metadata->serverLabel):QString{};
    if (label.isEmpty() && metadata) label=QString::fromStdString(metadata->label);
    if (label.isEmpty() && metadata) label=QString::fromStdString(metadata->serverId);
    QString entry;
    std::optional<client::OwnLocalNetworkBinding> binding;
    if (own && metadata && metadata->localNetwork) {
        entry=QString::fromStdString(metadata->localNetwork->entryCode);
        // Retain the binding while the same own profile is disconnected so a
        // pending roster lease can expire and withdraw routes before reconnect.
        if (configuredProfile_ && configuredProfile_->profileId==metadata->serverId) {
            binding=client::OwnLocalNetworkBinding{*metadata->localNetwork,
                {configuredProfile_->profileId,configuredProfile_->deviceId,configuredProfile_->manifestVersion,metadata->keyId},
                metadata->label.empty()?metadata->serverLabel:metadata->label};
        } else if ((ownLocalNetworkStagePending_ || ownLocalNetworkRoutesRejected_) &&
            ownLocalNetworks_ && ownLocalNetworks_->binding() &&
            ownLocalNetworks_->binding()->selection.profileId==metadata->serverId &&
            ownLocalNetworks_->binding()->selection.candidateId==metadata->keyId) {
            // A failed local rebind still needs the same-peer error/expired
            // presentation. With connected=false this retained identity cannot
            // issue control requests or authorize the retired tunnel.
            binding=ownLocalNetworks_->binding();
        }
    }
    if (ownLocalNetworks_) {
        const auto* active=activeCandidate();
        ownLocalNetworks_->setSource(std::move(binding),own && online() && active && metadata &&
            active->id==metadata->keyId && !poolConnectionPending());
    }
    localNetworks_->setOwnSource(ownLocalNetworks_.get(),own,std::move(label),key,std::move(entry));
}

void ClientOrchestrator::applyOwnLocalNetworkRoster(QString keyId,QString deploymentId,QStringList addresses,qint64 expiresAt)
{
    if (!ownLocalNetworks_ || !keyPool_ || !poolSourceActive_ || poolConnectionPending() ||
        keyId!=selectedPoolKeyId_ || deploymentId!=selectedPoolServerId_) return;
    bool changed=false;
    if (!keyPool_->updateLocalNetworkRoutes(keyId,deploymentId,addresses,expiresAt,changed)) {
        ownLocalNetworks_->routesApplied(false);
        // Revocation/expiry is fail closed even when durable route withdrawal
        // fails: the old tunnel is stopped and is never automatically retried.
        rejectOwnLocalNetworkRoutes();
        return;
    }
    if (!changed) {
        if (!addresses.empty() && configuredProfile_) keyPool_->renewLocalNetworkLease(keyId,configuredProfile_->manifestVersion);
        else ownLocalNetworks_->routesApplied(true);
        return;
    }
    ownLocalNetworkRestageKey_=keyId;
    ownLocalNetworkRestartRequested_=connectionRequested_ || online();
    ownLocalNetworkRestageGeneration_=requestGeneration_;
    ownLocalNetworkRestageDeadline_=std::chrono::steady_clock::now()+std::chrono::seconds(45);
    ownLocalNetworkRestageTimer_.start(100);
}
void ClientOrchestrator::rejectOwnLocalNetworkRoutes()
{
    ownLocalNetworkRoutesRejected_ = true;
    if (keyPool_) keyPool_->invalidateLocalNetworkRouteLease(selectedPoolKeyId_);
    if (reentryBlocked() || stopping()) {
        const auto key=selectedPoolKeyId_;
        QTimer::singleShot(100,this,[this,key] {if(poolSourceActive_ && ownLocalNetworkRoutesRejected_ && selectedPoolKeyId_==key) rejectOwnLocalNetworkRoutes();});
        return;
    }
    if (core_->activeCandidate()) core_->waitForNetwork();
    if (connectionRequested_ && !selectedPoolKeyId_.isEmpty()) {
        ownLocalNetworkRestartRequested_ = true;
        ownLocalNetworkRestageKey_ = selectedPoolKeyId_;
        ownLocalNetworkRestageGeneration_ = requestGeneration_;
        ownLocalNetworkRestageDeadline_ = std::chrono::steady_clock::now() + 45s;
        ownLocalNetworkRestageTimer_.start(3000);
    }
    publishConnectionChange();
}
void ClientOrchestrator::restageOwnLocalNetwork()
{
    if (!ownLocalNetworks_ || !keyPool_ || ownLocalNetworkRestageKey_.isEmpty()) return;
    if (!poolSourceActive_ || selectedPoolKeyId_!=ownLocalNetworkRestageKey_) {
        ownLocalNetworkRestageKey_.clear();return;
    }
    if (!ownLocalNetworkRestageDeadline_ || std::chrono::steady_clock::now()>=*ownLocalNetworkRestageDeadline_) {
        ownLocalNetworkRestageKey_.clear();ownLocalNetworks_->routesApplied(false);rejectOwnLocalNetworkRoutes();return;
    }
    if (reentryBlocked() || busy() || stopping() || poolConnectionPending()) {ownLocalNetworkRestageTimer_.start(100);return;}
    if (core_->activeCandidate()) {
        const auto expected=ownLocalNetworkRestageGeneration_;
        // Network-wait tears down the tunnel without ReleaseProtection. The
        // service permits local restaging in DisconnectedProtected and repeats
        // the definitive clean-session check under its mutation lease.
        core_->waitForNetwork();
        publishConnectionChange();
        if (expected!=ownLocalNetworkRestageGeneration_) {
            ownLocalNetworkRestartRequested_=false;
            if (poolSourceActive_ && !ownLocalNetworkRestageKey_.isEmpty()) ownLocalNetworkRestageTimer_.start(100);
            return;
        }
        if (!poolSourceActive_) return;
        ownLocalNetworkRestageTimer_.start(100);return;
    }
    if (keyPool_->busy()) {
        ownLocalNetworkRestageTimer_.start(100);return;
    }
    const auto key=ownLocalNetworkRestageKey_;ownLocalNetworkRestageKey_.clear();
    pendingPoolKeyId_=key;poolConnectRequested_=ownLocalNetworkRestartRequested_;
    ownLocalNetworkStagePending_=true;
    ownLocalNetworkRestartRequested_=false;
    keyPool_->stageForConnection(key);
}

bool ClientOrchestrator::canChangeConnectionSource() const noexcept
{
    return !applicationResetBusy_ && !canDisconnect() && !busy() && !stopping() && !reentryBlocked() &&
        !poolConnectionPending() && !serviceSessionDiscoveryPending() && !serviceStopCleanupPending() &&
        (!keyPool_ || !keyPool_->busy());
}

bool ClientOrchestrator::connectPoolKey(const QString& keyId)
{
    if (!keyPool_ || !keyPool_->available() || !vpnAgentFactory_ ||
        !canChangeConnectionSource() || keyPool_->serverIdForKey(keyId).isEmpty()) return false;
#if defined(__linux__) && !defined(__ANDROID__)
    if (desktopConnectionIntentEnabled_) linuxDesktopStopSerial_ = currentLinuxDesktopStopSerial();
#endif
    // Staging/underlay discovery can finish long after this explicit click.
    // Its automatic handoff must retain this authority, including while offline.
    const auto generation = splitTunnelUpdateGeneration_;
    if (!captureInitialProtectionBaseline()) {
        if (!ProtectionAuthorityRequiredForAdoption || runtimeIntent_ ||
            generation != splitTunnelUpdateGeneration_ || pendingCommand_ == PendingCommand::Stop) return false;
        desktopConnectionIntentToRestore_.reset();
        requestedPoolKey_ = keyId;
        desktopIntentNeedsAuthority_ = true;
        connectionRequested_ = true;
        rememberDesktopConnectionIntent(keyId);
        updateConnectionIntentRetry();
        publishConnectionChange();
        return true;
    }
    if (!poolSourceActive_) retainedOperatorServers_ = operatorServerPresentation();
    if (!clientLifecycle_->setLocalSourceActive(true)) return false;
    pendingPoolKeyId_ = keyId;
    requestedPoolKey_ = keyId;
    poolConnectRequested_ = true;
    if (!runtimeIntent_) {
        desktopConnectionIntentToRestore_.reset();
        connectionRequested_ = true;
        rememberDesktopConnectionIntent(keyId);
    }
    keyPool_->setConnectionActive(true);
    clearHomeActionError();
    emit keyPoolChanged();
    emit connectionChanged();
    synchronizeOwnLocalNetwork();
    keyPool_->stageForConnection(keyId);
    return true;
}

void ClientOrchestrator::acceptPoolConnection(const QString& keyId,
    agent::LocalAgentVpnProfileBinding binding,
    std::vector<failover::Candidate> candidates, failover::FailoverPolicy policy)
{
    if (keyId != pendingPoolKeyId_ || !keyPool_) return;
    // Stop and agent calls may pump the Qt event loop. Their ownership chain
    // must settle before replacing the core underneath the running operation.
    if (reentryBlocked() || stopping()) {
        QTimer::singleShot(50, this, [this, keyId, binding = std::move(binding),
                candidates = std::move(candidates), policy]() mutable {
            acceptPoolConnection(keyId, std::move(binding), std::move(candidates), policy);
        });
        return;
    }
    const QString serverId = keyPool_->serverIdForKey(keyId);
    const bool routeRestage=ownLocalNetworkStagePending_ && poolSourceActive_ &&
        selectedPoolKeyId_==keyId && selectedPoolServerId_==serverId && configuredProfile_ &&
        configuredProfile_->profileId==binding.profileId && configuredProfile_->deviceId==binding.deviceId &&
        configuredProfile_->manifestVersion<binding.manifestVersion;
    if (ownLocalNetworkStagePending_ && !routeRestage) {
        failPoolConnection(keyId);
        return;
    }
    const bool retainedProtection=routeRestage && agentAdapter_->isKillSwitchEnabled();
    pendingPoolKeyId_.clear();
    // Agent admission is already local. Never let a later operator signal
    // replace it, even if constructing the client-side binding fails.
    setPoolSourceActive(true);
    selectedPoolKeyId_ = keyId;
    selectedPoolServerId_ = serverId;
    // Keep the live request flag authoritative across service calls and state
    // notifications: a Stop delivered by a nested event loop clears it.
    ++requestGeneration_;
    const bool clean = !stopping() && !reentryBlocked() && !core_->activeCandidate() &&
        (routeRestage || (!serviceSessionPresent_ && state()==failover::ConnectionState::Disconnected &&
            core_->protectionState()==failover::ProtectionState::Unprotected));
    if (routeRestage) {
        // The previous core is already stopped with its guard retained. Do not
        // call its releasing disconnect while transferring this same own source.
        // Retain the previous binding as identity metadata until replacement
        // succeeds. If constructing the new local binding fails, a sanitized
        // explicit Retry must still recognize this protected same-source
        // transition; the LAN route barrier forbids using the retired core.
        awaitingConfiguredAgent_=true;configuredPersistentCore_=false;networkChangeTimer_.stop();
    } else retireConfiguredProfile();
    exitConstraint_ = {};
    exitConstraintPending_ = false;
    try {
        // Both UI and agent enforce the server boundary. The UI additionally
        // refuses a malformed preparation rather than widening the failover set.
        if (!clean || serverId.isEmpty() || candidates.empty() ||
            std::ranges::any_of(candidates, [&serverId](const auto& candidate) {
                return candidate.entryCode != "local" || candidate.faultDomain != serverId.toStdString();
            })) throw std::runtime_error("local_source_preparation_rejected");
        auto configured = vpnAgentFactory_(binding);
        if (configured && retainedProtection && !runtimeIntent_) configured->enableKillSwitch();
        if (!failoverPersistenceRuntime_ && failoverPersistenceFactory_) {
            failoverPersistenceRuntime_ = failoverPersistenceFactory_();
            installNetworkEventCallback();
        }
        if (!configured || !failoverPersistenceRuntime_ || !failoverPersistenceRuntime_->valid() ||
            !failoverPersistenceRuntime_->networkChangeMonitor->healthy()) {
            throw std::runtime_error("local_source_binding_unavailable");
        }
        auto adapter = runtimeTunnelAdapter(*configured);
        auto core = std::make_unique<failover::FailoverController>(candidates, policy, *adapter, clock_);
        installCoreHooks(*core);
        core_ = std::move(core);
        ++diagnosticsCoreEpoch_;
        agentAdapter_ = std::move(adapter);
        configuredAgent_ = std::move(configured);
        activeAgent_ = configuredAgent_.get();
        candidates_ = std::move(candidates);
        policy_ = policy;
        configuredProfile_ = std::move(binding);
#if defined(__linux__) && !defined(__ANDROID__)
        linuxDesktopRestagePoolKey_ = false;
#endif
        if (connectionRequested_) rememberDesktopConnectionIntent(keyId);
        ownLocalNetworkStagePending_=false;
        ownLocalNetworkRoutesRejected_=false;
        configuredExitRegion_.clear();
        configuredPersistentCore_ = false;
        if (routeRestage) poolConnectRequested_ = false;
        const auto scope = failoverPersistenceRuntime_->networkScopeProvider->currentScope();
        if (failoverPersistenceRuntime_->controllerLease->tryAcquire() ==
                failover::FailoverControllerLeaseStatus::Acquired &&
            scope.status == failover::NetworkScopeStatus::Available && activatePersistentCore(scope.scopeId)) {
            setAwaitingConfiguredAgent(false);
        }
        networkChangeTimer_.start();
        updateHealthPolling();
        emit keyPoolChanged();
        emit routeDataChanged();
        publishConnectionChange();
        if (ownLocalNetworks_) ownLocalNetworks_->routesApplied(true);
        if (poolConnectRequested_ && !awaitingConfiguredAgent_ && !routeRestage) {
            poolConnectRequested_ = false;
            if(runtimeIntent_) {if(runtimePoolPreparedCallback_)runtimePoolPreparedCallback_();}
            else if (!core_->activeCandidate() && !core_->automaticRecoveryPending()) startConnection(false);
        }
    } catch (...) {
        poolConnectRequested_ = false;
        ownLocalNetworkStagePending_=false;
        if (routeRestage && ownLocalNetworks_) ownLocalNetworks_->routesApplied(false);
        // Admission already advanced durable authority. Failure to construct
        // its local binding cannot authorize recovery with the retired core.
        if (routeRestage) rejectOwnLocalNetworkRoutes();
        updateConnectionIntentRetry();
        setHomeActionError(QStringLiteral("service_unavailable"));
        emit keyPoolChanged();
        emit routeDataChanged();
        publishConnectionChange();
    }
}

void ClientOrchestrator::failPoolConnection(const QString& keyId)
{
    if (keyId != pendingPoolKeyId_) return;
    if (reentryBlocked() || stopping()) {
        QTimer::singleShot(50, this, [this, keyId] { failPoolConnection(keyId); });
        return;
    }
    poolConnectRequested_ = false;
    const bool protectedRestage = std::exchange(ownLocalNetworkStagePending_, false);
#if defined(__linux__) && !defined(__ANDROID__)
    if (!protectedRestage && linuxDesktopRestagePoolKey_ && connectionRequested_) {
        pendingPoolKeyId_.clear();
        updateConnectionIntentRetry();
        setHomeActionError(QStringLiteral("service_unavailable"));
        publishConnectionChange();
        return;
    }
#endif
    if (!protectedRestage) {
        // The rejected request belonged to the saved key. Revoke it before
        // any notification or operator bootstrap can resume another source.
        connectionRequested_ = false;
        ++requestGeneration_;
        initialProtectionRequestBaseline_.reset();
        connectionAuthority_.reset();
        clearDesktopConnectionIntent();
        connectionIntentRetryTimer_.stop();
    }
    if (ownLocalNetworks_) ownLocalNetworks_->routesApplied(false);
    if (protectedRestage) {
        rejectOwnLocalNetworkRoutes();
    } else {
        retireConfiguredProfile();
        selectedPoolKeyId_.clear();
        selectedPoolServerId_.clear();
        setPoolSourceActive(false);
        (void)clientLifecycle_->setLocalSourceActive(false);
    }
    pendingPoolKeyId_.clear();
    setHomeActionError(QStringLiteral("connect_failed"));
    updateConnectionIntentRetry();
    emit keyPoolChanged();
    publishConnectionChange();
}

bool ClientOrchestrator::useOperatorProfile()
{
    if (!canChangeConnectionSource()) return false;
    const bool discardedRestore = discardPendingDesktopRestore();
    if (!poolSourceActive_ && !clientLifecycle_->localSourceActive()) {
        // Startup may have found a surviving local session whose admission
        // correctly refused the operator bootstrap. Once Stop confirms cleanup,
        // this explicit source choice retries that bootstrap without connecting.
        if (awaitingConfiguredAgent_) clientLifecycle_->start();
        if (discardedRestore) publishConnectionChange();
        return true;
    }
    retireConfiguredProfile();
    setPoolSourceActive(false);
    selectedPoolKeyId_.clear();
    selectedPoolServerId_.clear();
    requestedPoolKey_.clear();
    poolConnectRequested_ = false;
    connectionRequested_ = false;
    ++requestGeneration_;
    ownLocalNetworkRestageKey_.clear();ownLocalNetworkRestageTimer_.stop();
    ownLocalNetworkRoutesRejected_=false;
    const bool resumed = clientLifecycle_->setLocalSourceActive(false);
    emit keyPoolChanged();
    emit routeDataChanged();
    publishConnectionChange();
    return resumed;
}

bool ClientOrchestrator::removePoolKey(const QString& keyId)
{
    if (!keyPool_ || !canChangeConnectionSource()) return false;
    if (keyId == selectedPoolKeyId_ && !useOperatorProfile()) return false;
    return keyPool_->removeKey(keyId);
}

bool ClientOrchestrator::removePoolServer(const QString& serverId)
{
    if (!keyPool_ || !canChangeConnectionSource()) return false;
    if (serverId == selectedPoolServerId_ && !useOperatorProfile()) return false;
    return keyPool_->removeServer(serverId);
}



void ClientOrchestrator::setOpenVpnLanClientFactory(OpenVpnLanClientFactory factory)
{
#if defined(__ANDROID__)
    (void)factory;
    return;
#else
    if (!factory || openVpnLanWorker_) return;
    const auto auxiliaryEpoch = runtimeAuxiliaryObservation_.sourceEpoch + 1U;
    runtimeAuxiliaryObservation_ = {};
    runtimeAuxiliaryObservation_.sourceEpoch = auxiliaryEpoch;
    openVpnLanWorker_ = new OpenVpnLanWorker(std::move(factory));
    openVpnLanWorker_->moveToThread(&openVpnLanThread_);
    connect(&openVpnLanThread_, &QThread::finished, openVpnLanWorker_, &QObject::deleteLater);
    openVpnLanThread_.start();
    openVpnLanTimer_.setInterval(2000);
    connect(&openVpnLanTimer_, &QTimer::timeout, this, &ClientOrchestrator::refreshOpenVpnLanStatus);
    openVpnLanTimer_.start();
    updateLocalPolling();
    refreshOpenVpnLanStatus();
#endif
}

bool ClientOrchestrator::openVpnLanAvailable() const noexcept
{
#if defined(__ANDROID__)
    return false;
#else
    return openVpnLanStatusKnown_ && openVpnLanStatus_.available;
#endif
}

bool ClientOrchestrator::openVpnLanParentReady() const noexcept
{
#if defined(__ANDROID__)
    return false;
#else
    const auto* candidate = activeCandidate();
    return configuredAgent_ && configuredProfile_.has_value() && configuredPersistentCore_ &&
        !awaitingConfiguredAgent_ && !stopping() && state() == failover::ConnectionState::Online &&
        core_->protectionState() == failover::ProtectionState::Protected && candidate;
#endif
}

bool ClientOrchestrator::openVpnLanBusy() const noexcept { return openVpnLanBusy_; }
bool ClientOrchestrator::openVpnLanConnected() const noexcept
{
    return openVpnLanStatusKnown_ && openVpnLanStatus_.connected && openVpnLanParentReady();
}
bool ClientOrchestrator::openVpnLanCleanupRequired() const noexcept
{
    return openVpnLanStatus_.cleanupRequired;
}
bool ClientOrchestrator::openVpnLanProtectionRetained() const noexcept
{
    return openVpnLanStatus_.protectionRetained;
}

QString ClientOrchestrator::openVpnLanState() const
{
    if (!openVpnLanWorker_) return QStringLiteral("unavailable");
    if (!openVpnLanStatusKnown_) return openVpnLanBusy_ && !openVpnLanStatusAttempted_
        ? QStringLiteral("checking") : QStringLiteral("unknown");
    if (!openVpnLanStatus_.available) return QStringLiteral("unavailable");
    if (openVpnLanStatus_.cleanupRequired) return QStringLiteral("cleanup_required");
    if (openVpnLanStatus_.connected) return openVpnLanParentReady()
        ? QStringLiteral("connected") : QStringLiteral("parent_unavailable");
    if (openVpnLanStatus_.protectionRetained) return QStringLiteral("protected");
    return QStringLiteral("disconnected");
}

QString ClientOrchestrator::openVpnLanError() const { return openVpnLanError_; }
QStringList ClientOrchestrator::openVpnLanRoutes() const
{
    QStringList routes;
    for (const auto& route : openVpnLanStatus_.routes) routes.append(toQString(route));
    return routes;
}

void ClientOrchestrator::refreshOpenVpnLanStatus()
{
    if (backgroundWorkSuspended_) return;
    requestOpenVpnLanOperation(OpenVpnLanOperation::Status);
}

#ifdef _WIN32
namespace {

// A standalone (NSIS) OpenVPN, as the Devour installer detects it: its
// uninstall entry. Nothing from it is ever executed.
[[nodiscard]] std::optional<QString> legacyOpenVpnVersion()
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\OpenVPN",
            0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
        return std::nullopt;
    }
    wchar_t buffer[256]{};
    DWORD size = sizeof(buffer) - sizeof(wchar_t);
    DWORD type = 0;
    const bool hasUninstaller = RegQueryValueExW(key, L"UninstallString", nullptr, &type,
        reinterpret_cast<BYTE*>(buffer), &size) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ) && size > sizeof(wchar_t);
    QString version;
    std::fill(std::begin(buffer), std::end(buffer), L'\0');
    size = sizeof(buffer) - sizeof(wchar_t);
    if (RegQueryValueExW(key, L"DisplayVersion", nullptr, &type,
            reinterpret_cast<BYTE*>(buffer), &size) == ERROR_SUCCESS && type == REG_SZ) {
        version = QString::fromWCharArray(buffer).left(40);
    }
    RegCloseKey(key);
    if (!hasUninstaller) {
        return std::nullopt;
    }
    return version;
}

[[nodiscard]] QString currentUserSid()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<std::uint8_t> buffer(size);
    QString result;
    if (size > 0 && GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) {
        LPWSTR text = nullptr;
        if (ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &text)) {
            result = QString::fromWCharArray(text);
            LocalFree(text);
        }
    }
    CloseHandle(token);
    return result;
}

} // namespace
#endif

QString ClientOrchestrator::openVpnComponentState() const
{
#ifdef _WIN32
    if (openVpnComponentInstalling_) return QStringLiteral("installing");
    if (openVpnComponentProcessActive_) return QStringLiteral("install_pending");
    if (openVpnLanAvailable()) return QStringLiteral("installed");
    if (!openVpnUnavailableReason().isEmpty()) return QStringLiteral("install_failed");
    if (legacyOpenVpnVersion()) return QStringLiteral("legacy");
    return openVpnComponentFailed_ ? QStringLiteral("install_failed") : QStringLiteral("missing");
#else
    return QStringLiteral("unsupported");
#endif
}

QString ClientOrchestrator::openVpnLegacyVersion() const
{
#ifdef _WIN32
    return legacyOpenVpnVersion().value_or(QString{});
#else
    return {};
#endif
}

QString ClientOrchestrator::openVpnUnavailableReason() const
{
    // A confirmed runtime capability takes precedence over stale display
    // metadata. The string itself cannot turn any engine on.
    return openVpnLanAvailable() ? QString{} : machineOpenVpnUnavailableReason();
}



void ClientOrchestrator::installOpenVpnComponent()
{
#ifdef _WIN32
    if (openVpnComponentProcessActive_ || canDisconnect() || legacyOpenVpnVersion()) {
        return;
    }
    // The same provisioning the MSI runs, in its full mode: it adds the pinned
    // OpenVPN and enables the additional tunnels. Elevated through UAC, with
    // no console window; its transcript goes where the MSI's goes.
    const QString script = QDir::toNativeSeparators(QDir::cleanPath(
        QCoreApplication::applicationDirPath() + QStringLiteral("/../install-devour.ps1")));
    const QString sid = currentUserSid();
    if (!QFile::exists(script) || sid.isEmpty()) {
        openVpnComponentFailed_ = true;
        emit openVpnLanChanged();
        return;
    }
    wchar_t system[MAX_PATH]{};
    GetSystemDirectoryW(system, MAX_PATH);
    const std::wstring powershell = std::wstring(system) + L"\\WindowsPowerShell\\v1.0\\powershell.exe";
    const std::wstring arguments = (QStringLiteral(
        "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File \"%1\" "
        "-AcknowledgeUnsignedCanary -TargetUserSid %2 -LogPath \"%3\"")
        .arg(script, sid, QDir::toNativeSeparators(
            qEnvironmentVariable("ProgramData") + QStringLiteral("/Devour/install.log")))).toStdWString();
    SHELLEXECUTEINFOW execute{};
    execute.cbSize = sizeof(execute);
    execute.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    execute.lpVerb = L"runas";
    execute.lpFile = powershell.c_str();
    execute.lpParameters = arguments.c_str();
    execute.nShow = SW_HIDE;
    if (!ShellExecuteExW(&execute) || execute.hProcess == nullptr) {
        // Declined at the UAC prompt, or Windows could not start it.
        openVpnComponentFailed_ = true;
        emit openVpnLanChanged();
        return;
    }
    openVpnComponentInstalling_ = true;
    openVpnComponentProcessActive_ = true;
    openVpnComponentFailed_ = false;
    emit openVpnLanChanged();
    auto* timer = new QTimer(this);
    timer->setInterval(500);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(180);
    auto process = std::shared_ptr<void>(execute.hProcess, [](void* handle) { CloseHandle(handle); });
    connect(timer, &QTimer::timeout, this, [this, timer, process, deadline] {
        const auto waited = WaitForSingleObject(process.get(), 0U);
        if (waited == WAIT_TIMEOUT) {
            if (openVpnComponentInstalling_ && std::chrono::steady_clock::now() >= deadline) {
                openVpnComponentInstalling_ = false;
                emit openVpnLanChanged();
            }
            return;
        }
        DWORD code = 1;
        if (waited == WAIT_OBJECT_0) (void)GetExitCodeProcess(process.get(), &code);
        openVpnComponentInstalling_ = false;
        openVpnComponentProcessActive_ = false;
        openVpnComponentFailed_ = code != 0;
        openVpnLanStatusKnown_ = false;
        timer->stop();
        timer->deleteLater();
        emit openVpnLanChanged();
        QTimer::singleShot(3000, this, &ClientOrchestrator::refreshOpenVpnLanStatus);
    });
    timer->start();
#endif
}

void ClientOrchestrator::inspectOpenVpnLanFile(const QUrl& file)
{
    const auto generation = ++openVpnLanInspectionGeneration_;
    openVpnLanProfileCaAndServerEkuOnly_ = false;
    openVpnLanProfileInspecting_ = !file.isEmpty() && openVpnLanWorker_;
    emit openVpnLanProfileInspectionChanged();
    if (!openVpnLanProfileInspecting_) return;

    QPointer<ClientOrchestrator> guard(this);
    const bool queued = QMetaObject::invokeMethod(openVpnLanWorker_, [guard, file, generation] {
        bool caAndServerEkuOnly = false;
        try {
            const auto input = readOpenVpnLanFile(file);
            caAndServerEkuOnly = input.error.empty() && agent::openVpnLanProfileUsesCaAndServerEkuOnly(input.bytes);
        } catch (...) {
            // Inspection is advisory. Explicit Connect reports safe input errors.
        }
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, generation, caAndServerEkuOnly] {
            if (!guard || guard->openVpnLanInspectionGeneration_ != generation) return;
            guard->openVpnLanProfileInspecting_ = false;
            guard->openVpnLanProfileCaAndServerEkuOnly_ = caAndServerEkuOnly;
            emit guard->openVpnLanProfileInspectionChanged();
        }, Qt::QueuedConnection);
    }, Qt::QueuedConnection);
    if (!queued) {
        openVpnLanProfileInspecting_ = false;
        emit openVpnLanProfileInspectionChanged();
    }
}

void ClientOrchestrator::connectOpenVpnLanFile(
    const QUrl& file, const QString& routes, const QString& serverNameOverride)
{
    if (!clientLifecycle_->policyAllowsLegacyFeature(QStringLiteral("openvpn_lan"))) {
        openVpnLanError_ = QStringLiteral("client_policy_restricted");
        emit openVpnLanChanged();
        return;
    }
    if (openVpnLanBusy_) return;
    if (!openVpnLanAvailable() || openVpnLanStatus_.connected || openVpnLanStatus_.cleanupRequired) {
        openVpnLanError_ = openVpnLanAvailable() ? QStringLiteral("lan_state_conflict") : QStringLiteral("unavailable");
        emit openVpnLanChanged();
        return;
    }
    if (!openVpnLanParentReady()) {
        openVpnLanError_ = QStringLiteral("primary_vpn_required");
        emit openVpnLanChanged();
        return;
    }
    if (routes.trimmed().isEmpty() || routes.size() > static_cast<qsizetype>(agent::MaximumOpenVpnLanRoutesTextBytes) ||
        routes.toUtf8().size() > static_cast<qsizetype>(agent::MaximumOpenVpnLanRoutesTextBytes)) {
        openVpnLanError_ = routes.trimmed().isEmpty() ? QStringLiteral("routes_required") : QStringLiteral("routes_too_large");
        emit openVpnLanChanged();
        return;
    }
    if (serverNameOverride.size() > static_cast<qsizetype>(agent::MaximumOpenVpnLanServerNameBytes) ||
        std::ranges::any_of(serverNameOverride, [](QChar c) {
            const auto value = c.unicode();
            return !((value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
                (value >= '0' && value <= '9') || value == '_' || value == '.' || value == '-');
        })) {
        openVpnLanError_ = QStringLiteral("invalid_tls_identity");
        emit openVpnLanChanged();
        return;
    }
    requestOpenVpnLanOperation(OpenVpnLanOperation::Connect, file, routes, serverNameOverride);
}

void ClientOrchestrator::disconnectOpenVpnLan()
{
    requestOpenVpnLanOperation(OpenVpnLanOperation::Disconnect);
}

void ClientOrchestrator::releaseOpenVpnLanProtection()
{
    // Unknown/connected/cleanup states cannot authorize an explicit unblock.
    // The service independently repeats this check under its own state lock.
    if (!openVpnLanAvailable() || openVpnLanStatus_.connected || openVpnLanStatus_.cleanupRequired) {
        openVpnLanError_ = QStringLiteral("lan_state_conflict");
        emit openVpnLanChanged();
        return;
    }
    requestOpenVpnLanOperation(OpenVpnLanOperation::ReleaseProtection);
}

void ClientOrchestrator::requestOpenVpnLanOperation(const OpenVpnLanOperation operation,
    QUrl file, QString routes, QString serverNameOverride)
{
#if defined(__ANDROID__)
    (void)operation; (void)file; (void)routes; (void)serverNameOverride;
    return;
#endif
    if (!openVpnLanWorker_ || openVpnLanBusy_) return;
    openVpnLanBusy_ = true;
    if (operation != OpenVpnLanOperation::Status) openVpnLanError_ = QStringLiteral("none");
    emit openVpnLanChanged();
    QPointer<ClientOrchestrator> guard(this);
    auto* worker = openVpnLanWorker_;
    const bool mutation = operation != OpenVpnLanOperation::Status;
    const auto sourceEpoch = runtimeAuxiliaryObservation_.sourceEpoch;
    const auto sequence = mutation ? runtimeAuxiliaryObservation_.sequence + 1U : 0U;
    const bool queued = QMetaObject::invokeMethod(worker, [worker, guard, operation, sourceEpoch, sequence,
            file = std::move(file), routes = std::move(routes),
            serverNameOverride = std::move(serverNameOverride)] {
        auto result = worker->run(operation, file, routes, serverNameOverride);
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, operation, sourceEpoch, sequence, result = std::move(result)]() mutable {
            if (!guard) return;
            if (operation != OpenVpnLanOperation::Status && guard->runtimeAuxiliaryObservation_.sourceEpoch == sourceEpoch &&
                guard->runtimeAuxiliaryObservation_.sequence == sequence) {
                guard->runtimeAuxiliaryObservation_.completedSequence = sequence;
                guard->runtimeAuxiliaryObservation_.pending = false;
                guard->runtimeAuxiliaryObservation_.result = result;
            }
            guard->applyOpenVpnLanResult(std::move(result), operation == OpenVpnLanOperation::Status);
        }, Qt::QueuedConnection);
    }, Qt::QueuedConnection);
    if (queued && mutation) {
        runtimeAuxiliaryObservation_.sequence = sequence;
        runtimeAuxiliaryObservation_.pending = true;
        runtimeAuxiliaryObservation_.operation = operation == OpenVpnLanOperation::Connect ? QStringLiteral("connect") :
            operation == OpenVpnLanOperation::Disconnect ? QStringLiteral("stop") : QStringLiteral("release");
    }
}

void ClientOrchestrator::applyOpenVpnLanResult(agent::OpenVpnLanStatus result, const bool statusOnly)
{
    const QString error = safeOpenVpnLanError(result);
    if (!statusOnly || error != QStringLiteral("none") ||
        !openVpnLanStatusKnown_ || openVpnLanError_ == QStringLiteral("unavailable")) {
        openVpnLanError_ = error;
    }
    // On an unavailable/unauthenticated transport, do not pretend the service
    // cleaned up an earlier tunnel or released its protection. Show unknown.
    // A service without the LAN component is known, though: it cannot hold a
    // LAN tunnel.
    openVpnLanStatusKnown_ = result.error == agent::LocalAgentError::None || result.available ||
        result.error == agent::LocalAgentError::CapabilityUnavailable;
    if (result.error == agent::LocalAgentError::CapabilityUnavailable) result.available = false;
    if (openVpnLanStatusKnown_) openVpnLanStatus_ = std::move(result);
    openVpnLanStatusAttempted_ = true;
    // A missing/incompatible service should remain an actionable unknown
    // state, not blink back to "checking" every two seconds indefinitely.
    activeOpenVpnLanIntervalMs_ = openVpnLanStatusKnown_
        ? (openVpnLanStatus_.available ? 2000 : 60000) : 15000;
    updateLocalPolling();
    openVpnLanBusy_ = false;
    emit openVpnLanChanged();
}

QString ClientOrchestrator::diagnosticsState() const
{
#if defined(Q_OS_IOS)
    return QStringLiteral("not_enabled");
#else
    const auto observed = diagnostics::status();
    // The desktop "Diagnostic log" switch (AppPreferences) turned it off.
    if (!observed.active &&
        !QSettings().value(QStringLiteral("app/diagnosticsEnabled"), true).toBool())
        return QStringLiteral("disabled");
    if (observed.writeFailed) return QStringLiteral("write_failed");
    if (!observed.active) return QStringLiteral("unavailable");
    if (observed.dropped != 0) return QStringLiteral("incomplete");
    return QStringLiteral("active");
#endif
}

QString ClientOrchestrator::connectionState() const
{
    if (serviceStopCleanupPending()) return QStringLiteral("StoppedWithCleanupPending");
    if (desktopOwnerStopPending_) return stopping() ? QStringLiteral("Stopping") : QStringLiteral("StopUnconfirmed");
    if (serviceReconnectPending_) return QStringLiteral("Connecting");
    if (pendingNormalReconnectRelease_) return QStringLiteral("Disconnected");
    if (connectionRequested_ && !otherVpnName_.isEmpty() && !online()) return QStringLiteral("ForeignVpn");
    if (serviceStopProtectionRetained_ && !core_->activeCandidate())
        return QStringLiteral("OfflineProtected");
    if (serviceProtectionSuspended_) return protectionController_ && protectionController_->phase() == QStringLiteral("paused_open")
        ? QStringLiteral("Paused") : QStringLiteral("OfflineProtected");
    return QString::fromLatin1(failover::connectionStateName(state()));
}

QString ClientOrchestrator::activeCandidateId() const
{
    const failover::Candidate* candidate = activeCandidate();
    return candidate == nullptr ? QString{} : toQString(candidate->id);
}

QString ClientOrchestrator::activeEntryCode() const
{
    const failover::Candidate* candidate = activeCandidate();
    return candidate == nullptr ? QString{} : toQString(candidate->entryCode);
}

QString ClientOrchestrator::activeProtocol() const
{
    const failover::Candidate* candidate = activeCandidate();
    return candidate == nullptr ? QString{} : toQString(candidate->protocol);
}

QString ClientOrchestrator::activePublicProtocol() const
{
    const failover::Candidate* candidate = activeCandidate();
    if (candidate == nullptr) return {};
    const auto code = publicProtocolCode(candidate->protocol);
    return QString::fromUtf8(code.data(), static_cast<qsizetype>(code.size()));
}











QString ClientOrchestrator::standbyState() const
{
#if defined(__ANDROID__)
    switch (mobileServiceStandby().state) {
    case 1U: return QStringLiteral("Preparing");
    case 2U: return QStringLiteral("Ready");
    default: return QStringLiteral("Unavailable");
    }
#endif
    if (core_->egressOptimizationInProgress() &&
        core_->standbyState() == failover::StandbyState::Promoting) {
        return QStringLiteral("Ready");
    }
    return QString::fromLatin1(standbyStateName(core_->standbyState()));
}

double ClientOrchestrator::standbyProofAgeMilliseconds() const noexcept
{
    const auto age = core_->standbyProofAgeMilliseconds();
    return age ? static_cast<double>(*age) : -1.0;
}

QString ClientOrchestrator::standbyProofState() const
{
    if (standbyState() != QStringLiteral("Ready")) return QStringLiteral("unavailable");
    return core_->standbyEgressVerified() ? QStringLiteral("verified") :
        core_->standbyLastProofError() ? QStringLiteral("failed") : QStringLiteral("unverified");
}

QString ClientOrchestrator::standbyProofKind() const
{
    switch (core_->standbyProofKind()) {
    case agent::EgressProofKind::Https: return QStringLiteral("https");
    case agent::EgressProofKind::BoundUdpDns: return QStringLiteral("bound_udp_dns");
    case agent::EgressProofKind::None: return QStringLiteral("none");
    }
    return QStringLiteral("none");
}

quint32 ClientOrchestrator::standbyLastProofError() const noexcept
{
    return core_->standbyLastProofError();
}

QString ClientOrchestrator::standbyUnavailableReason() const
{
#if defined(__ANDROID__)
    const auto observation = mobileServiceStandby();
    if (observation.state != 0U) return {};
    switch (observation.reason) {
    case 1U: return QStringLiteral("agent_unsupported");
    case 2U: return QStringLiteral("no_eligible_candidate");
    case 3U: return QStringLiteral("prepare_failed");
    default: return QStringLiteral("service_unavailable");
    }
#endif
    if (core_->standbyState() != failover::StandbyState::Unavailable) {
        return {};
    }
    const auto reason = core_->standbyUnavailableReason();
    if (entryPool_.size() == 1U &&
        (reason == failover::StandbyUnavailableReason::NoEligibleCandidate ||
         reason == failover::StandbyUnavailableReason::NoDifferentEntry)) {
        return QStringLiteral("user_pool");
    }
    if (reason == failover::StandbyUnavailableReason::NoEligibleCandidate &&
        !standbyConstraintReason_.isEmpty()) {
        return standbyConstraintReason_;
    }
    return QString::fromLatin1(standbyUnavailableReasonCode(reason));
}

QString ClientOrchestrator::standbyErrorCode() const
{
#if defined(__ANDROID__)
    return {};
#else
    return toQString(core_->standbyErrorCode());
#endif
}


int ClientOrchestrator::standbyEligibleCandidateCount() const noexcept
{
#if defined(__ANDROID__)
    return mobileServiceStandby().candidate ? 1 : 0;
#else
    const std::size_t count = core_->standbyEligibleCandidateCount();
    return count > static_cast<std::size_t>((std::numeric_limits<int>::max)())
        ? (std::numeric_limits<int>::max)()
        : static_cast<int>(count);
#endif
}



bool ClientOrchestrator::online() const noexcept
{
    if (serviceReconnectPending_ || serviceProtectionSuspended_ || serviceStopCleanupPending()) return false;
    return state() == failover::ConnectionState::Online
        || state() == failover::ConnectionState::Degraded;
}

bool ClientOrchestrator::egressCheckFailing() const noexcept
{
    return egressCheckFailing_;
}

ClientOrchestrator::NameRulesDnsState ClientOrchestrator::nameRulesDnsState() const noexcept
{
    return static_cast<NameRulesDnsState>(core_->lastHealthSample().nameRulesDnsState);
}

double ClientOrchestrator::sessionReceivedBytes() const noexcept
{
    return static_cast<double>(displayedSessionReceivedBytes_);
}

double ClientOrchestrator::sessionSentBytes() const noexcept
{
    return static_cast<double>(displayedSessionSentBytes_);
}

bool ClientOrchestrator::trafficCountersAvailable() const noexcept
{
    const auto& sample = core_->lastHealthSample();
    return online() && sample.telemetryAvailable && sample.peerStatisticsAvailable &&
        sample.counterIdentity.isPeer();
}

bool ClientOrchestrator::automaticBackupAvailable() const noexcept
{
#if defined(__ANDROID__)
    return configuredPersistentCore_ && !awaitingConfiguredAgent_ &&
        core_->eligibleCandidateCount() > 1U;
#else
    return false;
#endif
}

bool ClientOrchestrator::busy() const noexcept
{
    if (pendingNormalReconnectRelease_ || serviceStopCleanupPending()) return false;
    // A saved-key Connect retained until the network is usable is still a
    // connection attempt: Home must offer Cancel for it.
    if (serviceReconnectPending_ || applicationResetBusy_ || reconnectTeardownInProgress_ || poolConnectionPending() ||
        (poolConnectRequested_ && awaitingConfiguredAgent_)) return true;
    switch (state()) {
    case failover::ConnectionState::Selecting:
    case failover::ConnectionState::Connecting:
    case failover::ConnectionState::Switching:
        return true;
    case failover::ConnectionState::Disconnected:
    case failover::ConnectionState::Online:
    case failover::ConnectionState::Degraded:
    case failover::ConnectionState::CoolingDown:
    case failover::ConnectionState::OfflineProtected:
        return false;
    }

    return false;
}

bool ClientOrchestrator::stopping() const noexcept
{
#if defined(__linux__) && !defined(__ANDROID__)
    if (protectionRecoveryMessage_ == RecoveryMessage::Running || ownerReleaseInFlight_) return true;
#endif
    return pendingCommand_ == PendingCommand::Stop || stopInProgress_;
}

bool ClientOrchestrator::stopRetryAvailable() const noexcept
{
#if defined(__linux__) && !defined(__ANDROID__)
    if (linuxAgentRecoveryAvailable_) return !stopping();
#endif
    return (serviceStopConfirmationExhausted_ || (serviceSessionUnadopted_ && !serviceReconnectPending_)) &&
        !stopping() && !serviceStopCleanupPending();
}

int ClientOrchestrator::automaticReconnectSeconds() const noexcept
{
    if (!connectionRequested_ || stopping() || protectionBlocksConnectionWork()) return -1;
    const auto remaining = core_->automaticRecoveryRemaining();
    if (remaining) return static_cast<int>(std::chrono::ceil<std::chrono::seconds>(*remaining).count());
    const int pending = connectionIntentRetryTimer_.remainingTime();
    return pending < 0 ? -1 : (pending + 999) / 1000;
}

bool ClientOrchestrator::offlineProtected() const noexcept
{
    if (pendingNormalReconnectRelease_ || desktopOwnerStopPending_) return false;
    return state() == failover::ConnectionState::OfflineProtected ||
        (!online() && protectionController_ && protectionController_->offlineBlockingObserved()) ||
        (serviceStopProtectionRetained_ && !core_->activeCandidate());
}

bool ClientOrchestrator::prototypeProtectionEnabled() const
{
    // Through the adapter: QML may ask while a service call is in flight.
    if (agentAdapter_) {
        return agentAdapter_->isKillSwitchEnabled();
    }
    return testMultiTunnelAgent_ != nullptr &&
        testMultiTunnelAgent_->isKillSwitchEnabled();
}

QString ClientOrchestrator::protectionState() const
{
    if (pendingNormalReconnectRelease_) return QStringLiteral("Unprotected");
    if (serviceStopProtectionRetained_ && !core_->activeCandidate())
        return QStringLiteral("DegradedProtected");
    return QString::fromLatin1(
        failover::protectionStateName(core_->protectionState()));
}

bool ClientOrchestrator::trafficProtected() const
{
    if (pendingNormalReconnectRelease_ || serviceStopCleanupPending()) return false;
    // Only the fully verified state may drive a "you are protected" claim in
    // the UI. Degraded and unknown both fail closed here on purpose.
    return core_->protectionState() == failover::ProtectionState::Protected;
}



unsigned ClientOrchestrator::startBlockers() const noexcept
{
    const bool manualCleanupRetry = serviceStopConfirmationExhausted_ && !core_->activeCandidate();
    unsigned mask = 0U;
    if (applicationResetBusy_) mask |= 1U;
    if (poolConnectionPending()) mask |= 2U;
    if (stopping()) mask |= 4U;
    if (serviceSessionDiscoveryPending()) mask |= 8U;
    if (serviceSessionPresent_ && !manualCleanupRetry) mask |= 16U;
    if ((serviceProtectionSuspended_ && !manualCleanupRetry) || serviceStopCleanupPending()) mask |= 32U;
    if (serviceStopProtectionRetained_) mask |= 64U;
    if (clientPolicyRestricted()) mask |= 128U;
    if (awaitingConfiguredAgent_) mask |= 256U;
    if (state() != failover::ConnectionState::Disconnected) mask |= 512U;
    if (core_->protectionState() != failover::ProtectionState::Unprotected) mask |= 1024U;
    if (!ownLocalNetworkRestageKey_.isEmpty()) mask |= 2048U;
    return mask;
}

bool ClientOrchestrator::canStart() const noexcept
{
    const unsigned mask = startBlockers();
#if defined(__ANDROID__)
    // Emit on admission transitions, never at the 20-Hz property-query rate.
    if (!lastStartBlockers_ || *lastStartBlockers_ != mask) {
        lastStartBlockers_ = mask;
        __android_log_print(mask ? ANDROID_LOG_WARN : ANDROID_LOG_INFO, "DevourVpn",
            "code=451 event=start_admission allowed=%u blockers=%u awaiting_agent=%u profile_ready=%u lifecycle_busy=%u persistent_core=%u state=%u",
            mask == 0U ? 1U : 0U, mask, awaitingConfiguredAgent_ ? 1U : 0U,
            clientProfileReady() ? 1U : 0U, clientLifecycleBusy() ? 1U : 0U,
            configuredPersistentCore_ ? 1U : 0U, static_cast<unsigned>(state()));
    }
#endif
    return mask == 0U;
}



void ClientOrchestrator::reportConnectionButtonPress()
{
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "DevourVpn",
        "code=452 event=power_pressed can_start=%u blockers=%u busy=%u profile_ready=%u lifecycle_busy=%u",
        canStart() ? 1U : 0U, startBlockers(), busy() ? 1U : 0U,
        clientProfileReady() ? 1U : 0U, clientLifecycleBusy() ? 1U : 0U);
#endif
}

bool ClientOrchestrator::serviceSessionDiscoveryPending() const noexcept
{
    return sessionControlClientFactory_ && !initialServiceDiscoveryFinished_;
}



bool ClientOrchestrator::canDisconnect() const noexcept
{
    if (serviceStopCleanupPending()) return false;
#if defined(__linux__) && !defined(__ANDROID__)
    if (linuxAgentRecoveryAvailable_) return true;
#endif
    return hasConnectionToStop();
}

bool ClientOrchestrator::startupConnectBlocked() const noexcept
{
#if defined(__linux__) && !defined(__ANDROID__)
    return linuxStartupConnectStopped_ || (linuxAgentRecoveryAvailable_ && !hasConnectionToStop());
#else
    return false;
#endif
}

bool ClientOrchestrator::hasConnectionToStop() const noexcept
{
    return offlineProtected() || poolConnectRequested_ || poolConnectionPending() ||
        (!ProtectionAuthorityRequiredForAdoption && desktopConnectionIntentToRestore_) ||
        serviceStopProtectionRetained_ || serviceSessionPresent_ || core_->canDisconnect() ||
        connectionRequested_ || state() != failover::ConnectionState::Disconnected ||
        core_->protectionState() !=
            failover::ProtectionState::Unprotected;
}

bool ClientOrchestrator::canRetry() const noexcept
{
    if (serviceStopCleanupPending()) return false;
    const bool manualCleanupRetry = serviceStopConfirmationExhausted_ && !core_->activeCandidate();
    return !applicationResetBusy_ && (!serviceSessionUnadopted_ || manualCleanupRetry) && (!serviceProtectionSuspended_ || manualCleanupRetry) &&
        !clientPolicyRestricted() && !awaitingConfiguredAgent_ &&
        (state() == failover::ConnectionState::OfflineProtected ||
            state() == failover::ConnectionState::CoolingDown || serviceStopProtectionRetained_);
}

bool ClientOrchestrator::demoMode() const noexcept
{
    return DEVOUR_ENABLE_DEMO_MODE != 0;
}

bool ClientOrchestrator::clientPolicyAvailable() const noexcept { return clientLifecycle_->policyAvailable(); }
bool ClientOrchestrator::clientPolicyBusy() const noexcept { return clientLifecycle_->policyBusy(); }
bool ClientOrchestrator::clientPolicyFresh() const noexcept { return clientLifecycle_->policyFresh(); }
bool ClientOrchestrator::clientPolicyRestricted() const noexcept { return !poolSourceActive_ && clientLifecycle_->policyRestricted(); }
bool ClientOrchestrator::clientPolicyUpdateRecommended() const noexcept { return clientLifecycle_->policyUpdateRecommended(); }
QString ClientOrchestrator::clientPolicyMinimumVersion() const { return clientLifecycle_->policyMinimumVersion(); }
QString ClientOrchestrator::clientPolicyRecommendedVersion() const { return clientLifecycle_->policyRecommendedVersion(); }
QString ClientOrchestrator::clientPolicyError() const { return clientLifecycle_->policyError(); }
bool ClientOrchestrator::clientPolicyFlagEnabled(const QString& name) const { return clientLifecycle_->policyFlagEnabled(name); }
void ClientOrchestrator::refreshClientPolicy() { clientLifecycle_->refreshPolicy(); }
void ClientOrchestrator::retryClientLifecycleInitialization()
{
    refreshSplitTunnelPolicy();
    if (!backgroundWorkSuspended_) clientLifecycle_->retryInitialization();
}

void ClientOrchestrator::setSplitTunnelRefreshCallback(std::function<void()> refresh)
{
    splitTunnelRefresh_ = std::move(refresh);
}

void ClientOrchestrator::refreshSplitTunnelPolicy()
{
    if (!backgroundWorkSuspended_ && splitTunnelRefresh_) splitTunnelRefresh_();
}

void ClientOrchestrator::splitTunnelPolicyUpdated()
{
    if (backgroundWorkSuspended_ || splitTunnelExplicitStop_ || (!connectionRequested_ && !online())) return;
    // DNS callbacks coalesce. The latest immutable policy travels inside the
    // next owned Connect; an unacknowledged global SetPolicy is never treated
    // as a live route update.
    if (!splitTunnelRestartPending_) {
        ++splitTunnelUpdateGeneration_;
        splitTunnelRestartPending_ = true;
        splitTunnelStopStarted_ = false;
        splitTunnelRestartDeadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(45);
    }
    splitTunnelUpdateTimer_.start();
}

void ClientOrchestrator::applySplitTunnelPolicyUpdate()
{
    if (!splitTunnelRestartPending_) return;
    const auto generation = splitTunnelUpdateGeneration_;
    if (backgroundWorkSuspended_ || !splitTunnelRestartDeadline_ ||
        std::chrono::steady_clock::now() >= *splitTunnelRestartDeadline_) {
        splitTunnelRestartPending_ = false;
        splitTunnelRestartDeadline_.reset();
        setHomeActionError(QStringLiteral("split_policy_update_failed"));
        return;
    }
    if (agentCallInFlight() || emittingFromCore_ || busy() || pendingCommand_ != PendingCommand::None) {
        splitTunnelUpdateTimer_.start();
        return;
    }
    if (!splitTunnelStopStarted_) {
        if (!connectionRequested_ && !online()) {
            splitTunnelRestartPending_ = false;
            splitTunnelRestartDeadline_.reset();
            return;
        }
        const bool disconnected = disconnectForReconnect();
        // Protected teardown pumps a nested loop; Stop/Cancel may have won.
        if (!splitTunnelRestartPending_ || splitTunnelExplicitStop_ ||
            generation != splitTunnelUpdateGeneration_) return;
        if (!disconnected) {
            splitTunnelRestartPending_ = false;
            splitTunnelRestartDeadline_.reset();
            setHomeActionError(QStringLiteral("split_policy_applies_on_reconnect"));
            return;
        }
        splitTunnelStopStarted_ = true;
        // Native disconnect pumps a nested UI loop. Explicit Stop/Cancel may
        // have cancelled this intent while its worker was retiring the tunnel.
        if (!splitTunnelRestartPending_ || splitTunnelExplicitStop_ ||
            generation != splitTunnelUpdateGeneration_) return;
    }
    if (agentCallInFlight() || pendingCommand_ != PendingCommand::None || serviceSessionPresent_ ||
        serviceSessionUnadopted_ || core_->activeCandidate()) {
        splitTunnelUpdateTimer_.start();
        return;
    }
    if (!splitTunnelRestartPending_ || splitTunnelExplicitStop_ ||
        generation != splitTunnelUpdateGeneration_) return;
    splitTunnelRestartPending_ = false;
    splitTunnelRestartDeadline_.reset();
    // Foreign/unsafe state is checked again without renewing the original Start authority.
    startConnection(false);
}

QObject* ClientOrchestrator::metadataController() const noexcept { return clientMetadata_.get(); }
QObject* ClientOrchestrator::devicesController() const noexcept
{
    // Constructed together with the lifecycle before QML observes CONSTANT.
    return clientDevices_.get();
}
QObject* ClientOrchestrator::localNetworkController() const noexcept { return localNetworks_.get(); }
QVariantMap ClientOrchestrator::devicePairing()const{return clientLifecycle_->pairingSnapshot();}
bool ClientOrchestrator::beginDevicePairing(const QString& code)
{return !canDisconnect() && clientLifecycle_->requestPairing(ClientPairingOperation::Begin,code);}
bool ClientOrchestrator::resumeDevicePairing()
{return !canDisconnect() && clientLifecycle_->requestPairing(ClientPairingOperation::Resume);}
bool ClientOrchestrator::pollDevicePairing()
{return !canDisconnect() && clientLifecycle_->requestPairing(ClientPairingOperation::Poll);}
bool ClientOrchestrator::completeDevicePairing()
{return !canDisconnect() && clientLifecycle_->requestPairing(ClientPairingOperation::Complete);}

void ClientOrchestrator::configureClientMetadata(ClientMetadataControllerOptions options)
{
    if(!clientDevices_)clientDevices_=std::make_unique<ClientDevicesController>(*clientLifecycle_,this);
    if(!localNetworks_)localNetworks_=std::make_unique<LocalNetworkController>(*clientLifecycle_,this);
    connect(clientLifecycle_.get(),&ClientLifecycleController::pairingChanged,this,&ClientOrchestrator::devicePairingChanged,Qt::UniqueConnection);
    connect(clientLifecycle_.get(),&ClientLifecycleController::changed,this,&ClientOrchestrator::devicePairingChanged,Qt::UniqueConnection);
    clientMetadata_ = std::make_unique<ClientMetadataController>(*clientLifecycle_, std::move(options), this);
    connect(clientMetadata_.get(), &ClientMetadataController::reportRequested, this,
        [this](const ClientMetadataController::Resource resource) {
            if (diagnosticsController_) diagnosticsController_->open(resource == ClientMetadataController::Resource::Notices
                ? DiagnosticsController::Source::Notices : DiagnosticsController::Source::ServerStatus);
            emit diagnosticReportRequested(resource == ClientMetadataController::Resource::Notices
                ? QStringLiteral("notices") : QStringLiteral("status"));
        });
}

void ClientOrchestrator::configureUpdateDiscovery(ClientUpdateDiscoveryOptions options)
{
    updateDiscovery_ = std::make_unique<ClientUpdateDiscoveryController>(std::move(options), this);
    const auto synchronize = [this] {
        const auto policy = clientLifecycle_->updateDiscoveryPolicy();
        updateDiscovery_->setSource(policy.updateFeed, policy.updateDeviceId,
            policy.expiresAt, policy.freshnessDeadline.value_or(std::chrono::steady_clock::time_point{}),
            policy.available && policy.fresh);
        updateDiscovery_->setAnnouncedVersion(clientLifecycle_->policyUpdateRecommended()
            ? clientLifecycle_->policyRecommendedVersion() : QString{});
    };
    connect(clientLifecycle_.get(), &ClientLifecycleController::changed,
        updateDiscovery_.get(), synchronize);
    synchronize();
}

QObject* ClientOrchestrator::diagnosticsController() const noexcept { return diagnosticsController_.get(); }

void ClientOrchestrator::configureDiagnosticsController(DiagnosticsControllerOptions options)
{
    diagnosticsController_ = std::make_unique<DiagnosticsController>(*clientLifecycle_, std::move(options), this);
}

QObject* ClientOrchestrator::protectionController() const noexcept { return protectionController_.get(); }

void ClientOrchestrator::configureWindowsUsers(std::shared_ptr<IWindowsUsersRuntime> runtime)
{
    windowsUsersController_=std::make_unique<WindowsUsersController>(std::move(runtime),this);
    (void)windowsUsersController_->reload();
}

void ClientOrchestrator::configureProtectionController(ProtectionControllerOptions options)
{
    protectionStatusTimer_.stop();
    protectionController_ = std::make_unique<ProtectionController>(std::move(options), this);
    connect(protectionController_.get(), &ProtectionController::statusRequested,
        clientLifecycle_.get(), &ClientLifecycleController::requestProtectionStatus);
    connect(protectionController_.get(), &ProtectionController::mutationRequested, this,
        [this](agent::ProtectionOperation operation, agent::ProtectionMutation mutation, QString key, quint64 context, quint64 sequence) {
            const bool removesBlocking = operation == agent::ProtectionOperation::Release ||
                (operation == agent::ProtectionOperation::SetMode &&
                    mutation.mode == agent::protection::ProtectionMode::NoBlocking);
            // The dedicated authenticated protection lane does not re-enter
            // the failover core or mutate its tunnel view. Only removal of
            // our blocking may pass a slow connect; all other operations
            // retain the existing serialization and freshness checks.
            if ((agentCallInFlight() || emittingFromCore_) && !removesBlocking) {
                auto snapshot = agent::ProtectionSnapshot{};
                snapshot.error = agent::protection::ProtectionError::Unavailable;
                protectionController_->applyStatus(snapshot, context, sequence);
                return;
            }
            if (operation == agent::ProtectionOperation::Pause || operation == agent::ProtectionOperation::Resume ||
                operation == agent::ProtectionOperation::Release) {
                serviceProtectionTransition_ = true; serviceProtectionSuspended_ = true;
                healthTimer_.stop();
                emit connectionChanged();
            }
            clientLifecycle_->requestProtectionMutation(operation, mutation, std::move(key), context, sequence);
        });
    connect(clientLifecycle_.get(), &ClientLifecycleController::protectionStatusReceived, protectionController_.get(),
        [this](agent::ProtectionSnapshot snapshot, quint64 context, quint64 sequence) { applyProtectionStatus(snapshot, context, sequence); });
    connect(protectionController_.get(), &ProtectionController::changed, this, &ClientOrchestrator::connectionChanged);
    protectionStatusTimer_.setInterval(1000);
    disconnect(&protectionStatusTimer_, nullptr, this, nullptr);
    connect(&protectionStatusTimer_, &QTimer::timeout, this, &ClientOrchestrator::refreshProtectionStatus);
    updateProtectionContext();
    protectionStatusTimer_.start();
    updateLocalPolling();
}

void ClientOrchestrator::updateProtectionContext()
{
    if (!protectionController_) return;
    const bool policyAllows = !clientPolicyRestricted();
    const bool quiescent = !agentCallInFlight() && !emittingFromCore_;
    protectionController_->setContext(clientLifecycle_->subscriptionGeneration(), policyAllows,
        policyAllows && quiescent && clientLifecycle_->policyAllowsLegacyFeature(QStringLiteral("vpn_pause")),
        policyAllows && quiescent && clientLifecycle_->policyAllowsLegacyFeature(QStringLiteral("strict_kill_switch")));
}

void ClientOrchestrator::refreshProtectionStatus()
{
    if (backgroundWorkSuspended_) return;
    updateProtectionContext();
    if (!protectedReconnectPending_ && connectionRequested_ && !online() && sessionControlClientFactory_ &&
        !reconnectStatusInFlight_ && observeInitialNormalRelease()) return;
    if (protectedReconnectPending_ &&
        sessionControlClientFactory_ && !reconnectStatusInFlight_) {
        // Deadline status must not wait behind the Connect/teardown that the
        // service is retiring. This read uses its separate authenticated lane.
        if (observeNormalReconnectRelease()) return;
    }
    if (protectionController_ && !agentCallInFlight()) (void)protectionController_->refreshStatus();
}

bool ClientOrchestrator::releaseOwnedProtection()
{
    if (desktopConnectionIntentEnabled_ && sessionControlClientFactory_) {
        stop();
        return true;
    }
    if (runtimeIntent_ && !revokeRuntimeIntent(client_runtime::RuntimeOperationKind::Stop)) return false;
    return protectionController_ && protectionController_->requestRelease();
}



bool ClientOrchestrator::recoverOwnedProtection()
{
    if (protectionRecoveryMessage_ == RecoveryMessage::Running) return false;
    if (std::exchange(protectionRecoveryMessage_, RecoveryMessage::None) != RecoveryMessage::None)
        emit presentationChanged();
    if (protectionController_ && protectionController_->available()) return releaseOwnedProtection();
#ifdef _WIN32
    if (!bootstrap::WindowsAgentIpcConfigured || !agent::isCanonicalSha256(bootstrap::WindowsAgentExpectedSha256)) return false;
    PWSTR knownRoot{};
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, KF_FLAG_DEFAULT_PATH, nullptr, &knownRoot))) return false;
    const auto path = std::filesystem::path(knownRoot) / L"Devour" / L"bin" / L"devour-vpn-agent.exe";
    CoTaskMemFree(knownRoot);
    const auto protectedChain = agent::holdWindowsProtectedPath(path, false);
    if (!protectedChain) return false;
    struct HeldExecutable { HANDLE value{INVALID_HANDLE_VALUE}; ~HeldExecutable() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); } };
    auto held = std::make_shared<HeldExecutable>();
    held->value = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    FILE_ATTRIBUTE_TAG_INFO tag{};
    const auto hash = agent::fileSha256(path);
    if (held->value == INVALID_HANDLE_VALUE || !GetFileInformationByHandleEx(held->value, FileAttributeTagInfo, &tag, sizeof(tag)) ||
        (tag.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0U ||
        !hash || !agent::sha256Equals(*hash, bootstrap::WindowsAgentExpectedSha256)) {
        protectionRecoveryMessage_ = RecoveryMessage::Unverified;
        emit connectionChanged(); return false;
    }
    SHELLEXECUTEINFOW execute{};
    execute.cbSize = sizeof(execute); execute.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    execute.lpVerb = L"runas"; execute.lpFile = path.c_str();
    execute.lpParameters = L"--recover-owned-protection"; execute.nShow = SW_HIDE;
    if (!ShellExecuteExW(&execute) || !execute.hProcess) {
        protectionRecoveryMessage_ = RecoveryMessage::ConfirmationDenied;
        emit connectionChanged(); return false;
    }
    protectionRecoveryMessage_ = RecoveryMessage::Running;
    auto* timer = new QTimer(this);
    auto process = std::shared_ptr<void>(execute.hProcess, [](void* handle) { CloseHandle(handle); });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    connect(timer, &QTimer::timeout, this, [this, timer, process, held, protectedChain, deadline] {
        const auto waited = WaitForSingleObject(process.get(), 0U);
        if (waited == WAIT_TIMEOUT && std::chrono::steady_clock::now() < deadline) return;
        DWORD code = 1U;
        if (waited == WAIT_OBJECT_0) (void)GetExitCodeProcess(process.get(), &code);
        protectionRecoveryMessage_ = waited != WAIT_OBJECT_0 ? RecoveryMessage::StillRunning
            : code == 0U ? RecoveryMessage::Restored
            : code == 11U ? RecoveryMessage::ServiceRunning
            : RecoveryMessage::Failed;
        timer->stop(); timer->deleteLater(); refreshProtectionStatus(); emit connectionChanged();
    });
    timer->start(100); emit connectionChanged(); return true;
#elif defined(__linux__) && !defined(__ANDROID__)
    if (!sessionControlClientFactory_ || stopping()) return false;
    protectionRecoveryMessage_ = RecoveryMessage::Running;
    emit connectionChanged();
    const bool restored = disconnectServiceAndConfirm();
    protectionRecoveryMessage_ = restored ? RecoveryMessage::Restored : RecoveryMessage::Failed;
    if (!restored) setHomeActionError(QStringLiteral("service_stop_unconfirmed"));
    publishConnectionChange();
    return restored;
#else
    protectionRecoveryMessage_ = RecoveryMessage::Unavailable;
    emit connectionChanged(); return false;
#endif
}

void ClientOrchestrator::applyProtectionStatus(agent::ProtectionSnapshot snapshot, const quint64 context, const quint64 sequence)
{
    if (!protectionController_ || context != clientLifecycle_->subscriptionGeneration()) return;
    if (!protectionController_->applyStatus(snapshot, context, sequence)) return;
    if (desktopOwnerStopPending_) return; // Stop settles on its authenticated status path.
    if (agent::validProtectionSnapshot(snapshot) && reconcileObservedServiceRelease(snapshot)) return;
    if (!snapshot.available || !agent::validProtectionSnapshot(snapshot)) return;
    if (!connectionRequested_ && serviceDisconnectError_ != DisconnectError::None) {
        // Read-only status may update the projection, but cannot resume an
        // older connection while the user's Stop is still unconfirmed.
        serviceProtectionSuspended_ = true;
        healthTimer_.stop();
        publishConnectionChange();
        return;
    }
    using Phase = agent::protection::ProtectionPhase;
    if (serviceRecoveryPending() && connectionRequested_ &&
        snapshot.phase != Phase::OnlineProtected) {
        // The service restores its own journal before fresh readiness. A
        // temporary startup Open/Recovery snapshot cannot cancel that intent.
        publishConnectionChange();
        return;
    }
    if (snapshot.error == agent::protection::ProtectionError::None) {
        serviceStopProtectionRetained_ = snapshot.mode != agent::protection::ProtectionMode::NoBlocking &&
            snapshot.phase == Phase::DisconnectedProtected && snapshot.observed == agent::ProtectionObservation::Protected;
    }
    const bool cleanOpen = snapshot.observed == agent::ProtectionObservation::Open || snapshot.observed == agent::ProtectionObservation::Absent;
    if (protectedReconnectPending_ && protectedReconnectEpoch_ &&
        snapshot.error == agent::protection::ProtectionError::None &&
        snapshot.generation.machineSessionId == protectedReconnectEpoch_->machineSessionId &&
        snapshot.generation.value >= protectedReconnectEpoch_->value)
        protectedReconnectMode_ = snapshot.mode;
    if (protectedReconnectPending_ &&
        snapshot.phase == Phase::IdleOpen && cleanOpen) {
        (void)observeNormalReconnectRelease();
        return;
    }
    if (snapshot.phase == Phase::PausedOpen && cleanOpen) {
        serviceProtectionSuspended_ = true; serviceProtectionTransition_ = true;
        if (!servicePauseCacheAdopted_ && !agentCallInFlight())
            servicePauseCacheAdopted_ = core_->adoptServiceOwnedCleanup(true, false);
        healthTimer_.stop();
    } else if (snapshot.phase == Phase::OnlineProtected &&
        (serviceProtectionTransition_ || serviceProtectionSuspended_)) {
        if (!agentCallInFlight() && core_->adoptServiceOwnedCleanup(true, true)) {
            serviceProtectionSuspended_ = false; serviceProtectionTransition_ = false; servicePauseCacheAdopted_ = false;
            (void)runRuntimeConnectionWork([&] { core_->pollHealth(); }); updateHealthPolling();
        }
    } else if ((snapshot.phase == Phase::IdleOpen && cleanOpen &&
        (serviceProtectionTransition_ || serviceProtectionSuspended_)) ||
        (snapshot.phase == Phase::DisconnectedProtected && snapshot.observed == agent::ProtectionObservation::Protected &&
            (serviceProtectionTransition_ || serviceProtectionSuspended_ || !connectionRequested_))) {
        if (!agentCallInFlight() && core_->adoptServiceOwnedCleanup(false, snapshot.phase == Phase::DisconnectedProtected)) {
            serviceProtectionSuspended_ = false; serviceProtectionTransition_ = false; servicePauseCacheAdopted_ = false;
            if (!ProtectionAuthorityRequiredForAdoption || runtimeIntent_) connectionRequested_ = false;
            ++requestGeneration_;
            updateHealthPolling();
        }
    } else if (snapshot.phase == Phase::RecoveryProtected || snapshot.phase == Phase::SafeModeProtected) {
        serviceProtectionSuspended_ = true;
        updateHealthPolling();
    } else if (serviceProtectionTransition_ && snapshot.error != agent::protection::ProtectionError::None &&
        snapshot.phase == Phase::OnlineProtected) {
        serviceProtectionSuspended_ = false; serviceProtectionTransition_ = false; updateHealthPolling();
    }
    publishConnectionChange();
}

void ClientOrchestrator::openConnectionDiagnostics()
{
    if (!diagnosticsController_) return;
    diagnosticsController_->open(DiagnosticsController::Source::Connection);
    emit diagnosticReportRequested(QStringLiteral("connection"));
}

QObject* ClientOrchestrator::subscriptionController() const noexcept { return clientSubscription_.get(); }

void ClientOrchestrator::configureClientSubscription(ClientSubscriptionControllerOptions options)
{
    if (!options.notificationsAvailable) options.notificationsAvailable = [this] { return subscriptionNotificationsAvailable_; };
    auto sink = std::move(options.notify);
    options.notify = [this, sink = std::move(sink)](const SubscriptionNotification& notification) {
        // An injected sink owns delivery completely. Emitting the native-tray
        // path as well would duplicate delivery and could escape a fake sink.
        if (sink) return sink(notification);
        if (!subscriptionNotificationsAvailable_) return SubscriptionNotificationDelivery::Unavailable;
        emit subscriptionReminderMessage(notification.title, notification.body);
        return SubscriptionNotificationDelivery::Submitted;
    };
    clientSubscription_ = std::make_unique<ClientSubscriptionController>(*clientLifecycle_, std::move(options), this);
    clientSubscription_->setLocale(clientLifecycle_->metadataLocale());
    connect(clientLifecycle_.get(), &ClientLifecycleController::metadataChanged, clientSubscription_.get(),
        [this] { clientSubscription_->setLocale(clientLifecycle_->metadataLocale()); });
    connect(clientSubscription_.get(), &ClientSubscriptionController::changed,
        this, &ClientOrchestrator::subscriptionDataChanged);
    connect(clientSubscription_.get(), &ClientSubscriptionController::focusRenewalRequested,
        this, &ClientOrchestrator::focusSubscriptionRequested);
}

bool ClientOrchestrator::renewSubscription() { return clientSubscription_ && clientSubscription_->renewSubscription(); }
void ClientOrchestrator::refreshSubscription() { if (clientSubscription_) clientSubscription_->refresh(); }
void ClientOrchestrator::setSubscriptionNotificationAvailable(const bool available)
{
    if (subscriptionNotificationsAvailable_ == available) return;
    subscriptionNotificationsAvailable_ = available;
    if (clientSubscription_) clientSubscription_->reevaluateNotifications();
}
void ClientOrchestrator::subscriptionNotificationActivated() { if (clientSubscription_) clientSubscription_->notificationActivated(); }

void ClientOrchestrator::requestMetadataReport(const QString& resource)
{
    if (resource == QStringLiteral("notices")) clientMetadata_->requestReport(ClientMetadataController::Resource::Notices);
    else if (resource == QStringLiteral("status")) clientMetadata_->requestReport(ClientMetadataController::Resource::Status);
}

bool ClientOrchestrator::clientLifecycleConfigured() const noexcept
{
    return clientLifecycle_->configured();
}

bool ClientOrchestrator::clientLifecycleBusy() const noexcept
{
    return !poolSourceActive_ && clientLifecycle_->busy();
}

int ClientOrchestrator::exitSwitchElapsedSeconds() const noexcept
{
    return poolSourceActive_ ? 0 : clientLifecycle_->exitSwitchElapsedSeconds();
}

bool ClientOrchestrator::clientServiceStarting() const noexcept
{
    return !serviceStopCleanupPending() && !poolSourceActive_ && (clientLifecycle_->serviceStarting() ||
        (clientProfileReady() && serviceSessionDiscoveryPending()));
}

QString ClientOrchestrator::clientLifecycleState() const
{
    return clientLifecycle_->state();
}

QString ClientOrchestrator::clientLifecycleError() const
{
    return clientLifecycle_->error();
}



void ClientOrchestrator::setHomeActionError(QString code)
{
    if (isEgressDiagnosticError(code)) return;
    if (code == QStringLiteral("split_policy_applies_on_reconnect") ||
        code == QStringLiteral("split_policy_update_failed")) {
        if (deferredSplitPolicyNotice_ != code) {
            deferredSplitPolicyNotice_ = std::move(code);
            emit homeActionErrorChanged();
        }
        return;
    }
    if (homeErrorNeedsFreshAdmission(code)) {
        const auto* control = dynamic_cast<const agent::ILocalAgentSessionControl*>(configuredAgent_.get());
        homeErrorConnectReceipt_ = {control, control ? control->acceptedConnectSequence() : 0U};
    }
    if (homeActionErrorCode_ == code) return;
    homeActionErrorCode_ = std::move(code);
    emit homeActionErrorChanged();
}

void ClientOrchestrator::clearHomeActionError()
{
    setHomeActionError({});
}

void ClientOrchestrator::reportConnectPreparationFailure()
{
    traceConnectCommand(8U, "route_preparation_refused");
    homeConnectionActionPending_ = false;
    setHomeActionError(QStringLiteral("connect_failed"));
}

bool ClientOrchestrator::clientProfileReady() const noexcept
{
    return poolSourceActive_ ? !awaitingConfiguredAgent_ : clientLifecycle_->profileReady();
}

bool ClientOrchestrator::clientProfileAcquisitionPending() const noexcept
{
    return !poolSourceActive_ && clientLifecycle_->profileAcquisitionPending();
}

int ClientOrchestrator::expediteClientProfile()
{
    if (poolSourceActive_) return 2;
    switch (clientLifecycle_->expediteProfileAcquisition()) {
    case ClientLifecycleController::ProfileExpedite::Started: return 0;
    case ClientLifecycleController::ProfileExpedite::Deferred: return 1;
    case ClientLifecycleController::ProfileExpedite::Unavailable: break;
    }
    return 2;
}

bool ClientOrchestrator::clientCanImportProfile() const noexcept
{
    return !applicationResetBusy_ && clientLifecycle_->canImportProfile();
}

QString ClientOrchestrator::clientProfileImportState() const
{
    return clientLifecycle_->profileImportState();
}

QString ClientOrchestrator::clientProfileImportError() const
{
    return clientLifecycle_->profileImportError();
}

QString ClientOrchestrator::clientProfileImportRequest() const
{
    return clientLifecycle_->profileImportRequest();
}

bool ClientOrchestrator::clientNeedsAccessKey() const noexcept
{
    return !applicationResetBusy_ && !poolSourceActive_ && clientLifecycle_->needsAccessKey();
}

bool ClientOrchestrator::clientRecoverable() const noexcept
{
    return !applicationResetBusy_ && !poolSourceActive_ && clientLifecycle_->recoverable();
}

bool ClientOrchestrator::clientCatalogBusy() const noexcept
{
    return clientLifecycle_->catalogBusy();
}

bool ClientOrchestrator::clientCatalogReady() const noexcept
{
    return clientLifecycle_->catalogReady();
}

QString ClientOrchestrator::clientCatalogError() const
{
    return clientLifecycle_->catalogError();
}

QString ClientOrchestrator::clientCatalogSource() const
{
    return clientLifecycle_->catalogSource();
}

QString ClientOrchestrator::clientCatalogScheduleError() const
{
    return clientLifecycle_->catalogScheduleError();
}

QStringList ClientOrchestrator::clientCatalogProtocols() const
{
    return clientLifecycle_->catalogProtocols();
}

QString ClientOrchestrator::managedProtocolPin() const
{
    return managedProtocolPin_;
}

QString ClientOrchestrator::routePreferenceError() const
{
    return routePreferenceError_;
}

QString ClientOrchestrator::routeValidationContext() const
{
    // Exactly the inputs of eligibleCandidateIdsForConstraints(), plus the
    // source: what a protocol refusal was computed on. Content based, so a
    // re-publication of the same route keeps the same identity.
    const auto sortedCodes = [](const std::unordered_set<std::string>& codes) {
        QStringList list;
        list.reserve(static_cast<qsizetype>(codes.size()));
        for (const auto& code : codes) list.append(QString::fromStdString(code));
        list.sort();
        return list.join(QLatin1Char(','));
    };
    // The validator works on a set of candidates: a reordered plan is the
    // same route.
    QStringList candidates;
    candidates.reserve(static_cast<qsizetype>(candidates_.size()));
    for (const auto& candidate : candidates_) {
        const std::string_view protocol = publicProtocolCode(candidate.protocol);
        candidates.append(QString::fromStdString(candidate.id) + QLatin1Char('|') +
            QString::fromUtf8(protocol.data(), static_cast<qsizetype>(protocol.size())) +
            QLatin1Char('|') + QString::fromStdString(candidate.entryCode));
    }
    candidates.sort();
    QStringList parts;
    parts.reserve(candidates.size() + 3);
    parts.append(poolSourceActive_ ? QStringLiteral("source=pool") : QStringLiteral("source=operator"));
    parts.append(candidates);
    parts.append(QStringLiteral("entries=") + sortedCodes(entryPool_));
    parts.append(QStringLiteral("exit=") + sortedCodes(exitConstraint_.entries));
    if (exitConstraint_.required)
        parts.append(QStringLiteral("exit_protocols=") + sortedCodes(exitConstraint_.protocols));
    return parts.join(QLatin1Char('\n'));
}

int ClientOrchestrator::eligibleCandidateCount() const noexcept
{
    const std::size_t count = core_->eligibleCandidateCount();
    return count > static_cast<std::size_t>((std::numeric_limits<int>::max)())
        ? (std::numeric_limits<int>::max)()
        : static_cast<int>(count);
}



QString ClientOrchestrator::exitRegion() const
{
    if (poolSourceActive_) return {};
    return clientLifecycleConfigured()
        ? QString::fromStdString(clientLifecycle_->serviceStarting() && !clientLifecycle_->profileReady()
            ? clientLifecycle_->cachedConnectionExitRegion() : clientLifecycle_->connectionExitRegion())
        : QString{};
}







void ClientOrchestrator::selectExit(const QString& code)
{
    if (runtimeIntent_ && !std::exchange(runtimeSelectionMutation_, false)) {
        routePreferenceError_ = QStringLiteral("operation_admission_required");
        publishConnectionChange();
        return;
    }
    // Nothing may start or switch a connection while Stop runs.
    if (stopping() || poolSourceActive_ || poolConnectionPending()) return;
    if (clientLifecycleConfigured()) {
        const auto& exits = clientLifecycle_->exits();
        if (exits && exits->available) {
            const auto option = std::ranges::find(exits->options, code.toStdString(), &client::ExitOption::code);
            if (option != exits->options.end() && !exitMatchesRoute(*option)) {
                routePreferenceError_ = QStringLiteral("no_eligible_candidate");
                publishConnectionChange();
                return;
            }
        }
        clientLifecycle_->selectExit(code);
    }
}

bool ClientOrchestrator::setExitMode(const QString& mode)
{
    if (runtimeIntent_ && !std::exchange(runtimeSelectionMutation_, false)) {
        routePreferenceError_ = QStringLiteral("operation_admission_required");
        publishConnectionChange();
        return false;
    }
    if (stopping() || poolSourceActive_ || poolConnectionPending() || !clientLifecycleConfigured()) return false;
    const auto requested = mode == QStringLiteral("automatic") ? std::optional{ExitMode::Automatic}
        : mode == QStringLiteral("preferred") ? std::optional{ExitMode::Preferred}
        : mode == QStringLiteral("required") ? std::optional{ExitMode::Required} : std::nullopt;
    if (!requested) return false;
    if (*requested == ExitMode::Required) {
        // Refused here, while the connection is still up, rather than by an
        // empty route after the switch.
        const auto& exits = clientLifecycle_->exits();
        const auto* option = exits ? exits->currentOption() : nullptr;
        if (!option || !exitMatchesRoute(*option, true)) {
            routePreferenceError_ = QStringLiteral("no_eligible_candidate");
            publishConnectionChange();
            return false;
        }
    }
    return clientLifecycle_->setExitMode(*requested);
}

std::vector<std::pair<QString, int>> ClientOrchestrator::exitPaths(const client::ExitOption& option) const
{
    // Each measured way to the exit: the entry's ping target and the
    // operator's round trip from that entry to the exit.
    std::vector<std::pair<QString, int>> paths;
    const auto& labels = clientLifecycle_->connectionEntryLabels();
    const auto protocol = managedProtocolPin_.toStdString();
    for (const auto& sample : option.entryPings) {
        const auto label = labels.find(sample.entry);
        if (label == labels.end() || label->second.pingHost.empty() ||
            std::ranges::none_of(clientLifecycle_->connectionCandidates(), [&](const auto& candidate) {
                return candidate.entryCode == sample.entry && matchesEntryPreferences(candidate, protocol);
            })) continue;
        paths.emplace_back(QString::fromStdString(label->second.pingHost), sample.milliseconds);
    }
    return paths;
}

QStringList ClientOrchestrator::automaticExitHosts() const
{
    QStringList hosts;
    if (poolSourceActive_ || !clientLifecycleConfigured()) return hosts;
    const auto& exits = clientLifecycle_->exits();
    if (!exits || !exits->chooseExit || clientLifecycle_->exitPreference().mode != ExitMode::Automatic) return hosts;
    if (online()) return hosts;
    for (const auto& option : exits->options) {
        if (option.locked) continue;
        for (const auto& [host, milliseconds] : exitPaths(option))
            if (!hosts.contains(host)) hosts.append(host);
    }
    return hosts;
}

void ClientOrchestrator::chooseAutomaticExit(const QVariantMap& entryRoundTrips)
{
    if (poolSourceActive_ || stopping() || !clientLifecycleConfigured() || clientLifecycle_->exitBusy()) return;
    const auto& exits = clientLifecycle_->exits();
    if (!exits || !exits->chooseExit || clientLifecycle_->exitPreference().mode != ExitMode::Automatic) return;
    // Connected, pings would travel inside the tunnel. The way to the entry in
    // use is common to every exit, so the rest of the path decides.
    const auto* const active = online() ? activeCandidate() : nullptr;
    const auto roundTrip = [&](const client::ExitOption& option) {
        auto best = (std::numeric_limits<int>::max)();
        if (active) {
            for (const auto& sample : option.entryPings)
                if (sample.entry == active->entryCode) best = (std::min)(best, sample.milliseconds);
            return best;
        }
        for (const auto& [host, milliseconds] : exitPaths(option)) {
            const auto entry = entryRoundTrips.value(host, -1).toInt();
            if (entry >= 0) best = (std::min)(best, entry + milliseconds);
        }
        return best;
    };
    const auto* const current = exits->currentOption();
    const int now = current ? roundTrip(*current) : (std::numeric_limits<int>::max)();
    // Nothing to compare with: the working exit stays.
    if (current && now == (std::numeric_limits<int>::max)()) return;
    const client::ExitOption* fastest = nullptr;
    int shortest = now;
    for (const auto& option : exits->options) {
        if (option.locked || &option == current || !exitMatchesRoute(option)) continue;
        if (const int candidate = roundTrip(option); candidate < shortest) {
            shortest = candidate;
            fastest = &option;
        }
    }
    // A few milliseconds are noise and not worth moving the device.
    if (!fastest || (current && now - shortest < (std::max)(10, now / 10))) return;
    clientLifecycle_->selectExit(QString::fromStdString(fastest->code), true);
}

bool ClientOrchestrator::reconnectWithProtocol(
    const QString& publicCatalogCode)
{
    if (runtimeIntent_ && !std::exchange(runtimeSelectionMutation_, false)) {
        routePreferenceError_ = QStringLiteral("operation_admission_required");
        publishConnectionChange();
        return false;
    }
    if (clientPolicyRestricted()) {
        routePreferenceError_ = QStringLiteral("client_policy_restricted");
        publishConnectionChange();
        return false;
    }
    if (stopping()) {
        routePreferenceError_ = QStringLiteral("connection_locked");
        publishConnectionChange();
        return false;
    }
    if (state() == failover::ConnectionState::Disconnected) {
        return setManagedProtocolPin(publicCatalogCode);
    }
    // A service call is still running off the UI thread: never stop and
    // start underneath it; the choice stays unapplied and says so.
    if (reentryBlocked()) {
        routePreferenceError_ = QStringLiteral("connection_locked");
        publishConnectionChange();
        return false;
    }
    std::unordered_set<std::string> candidateIds;
    QString validationError;
    if (!eligibleCandidateIdsForConstraints(
            publicCatalogCode, candidateIds, validationError)) {
        routePreferenceError_ = validationError;
        publishConnectionChange();
        return false;
    }
#if !defined(__ANDROID__)
    // Pinning the protocol the live tunnel already uses, or dropping the pin,
    // keeps that tunnel: the core takes the new scope live, so later failover
    // honours it at once. If the core is mid-selection it refuses and the
    // reconnect below applies the choice. Android's service owns a failover
    // plan fixed at start, so it always reconnects.
    const auto* active = activeCandidate();
    const QString normalized = publicCatalogCode.trimmed().toLower();
    if (!poolSourceActive_ && active != nullptr &&
        (normalized.isEmpty() ||
         publicProtocolCode(active->protocol) == normalized.toStdString())) {
        const QString previousPin = managedProtocolPin_;
        managedProtocolPin_ = normalized;
        auto scope = hasRouteConstraints()
            ? std::optional<std::unordered_set<std::string>>{candidateIds}
            : std::nullopt;
        if (core_->setEligibleCandidateIdsKeepingActive(std::move(scope))) {
            routePreferenceError_.clear();
            emit clientLifecycleChanged();
            publishConnectionChange();
            return true;
        }
        managedProtocolPin_ = previousPin;
    }
#endif
    const auto reconnectGeneration = splitTunnelUpdateGeneration_;
    if (!disconnectForReconnect()) {
        if (pendingProtectedReconnectRequest_ && !runtimeIntent_)
            pendingReconnectRouteChange_ = [this, publicCatalogCode] { (void)setManagedProtocolPin(publicCatalogCode); };
        publishConnectionChange();
        return false;
    }
    // Reconnect even when the pin is refused, so the user is not left
    // without the connection they had; the refusal stays visible.
    const bool applied = setManagedProtocolPin(publicCatalogCode);
    if (splitTunnelUpdateGeneration_ != reconnectGeneration) return applied;
    startConnection(false);
    return applied;
}

bool ClientOrchestrator::setManagedProtocolPin(
    const QString& publicCatalogCode)
{
    if (runtimeIntent_ && !std::exchange(runtimeSelectionMutation_, false)) {
        routePreferenceError_ = QStringLiteral("operation_admission_required");
        publishConnectionChange();
        return false;
    }
    if (poolSourceActive_) return true;
    if (poolConnectionPending()) return false;
    if (state() != failover::ConnectionState::Disconnected) {
        routePreferenceError_ = QStringLiteral("connection_locked");
        publishConnectionChange();
        return false;
    }

    const QString normalized = publicCatalogCode.trimmed().toLower();
    if (normalized.isEmpty()) {
        // Dropping the protocol pin keeps any entry-pool constraint in force.
        const QString previousPin = managedProtocolPin_;
        managedProtocolPin_.clear();
        if (!applyManagedProtocolConstraint()) {
            managedProtocolPin_ = previousPin;
            routePreferenceError_ = QStringLiteral("constraint_rejected");
            publishConnectionChange();
            return false;
        }
        routePreferenceError_.clear();
        (void)applyStandbyCandidateConstraint();
        if (previousPin != managedProtocolPin_) emit clientLifecycleChanged();
        publishConnectionChange();
        return true;
    }

    const std::string requested = normalized.toStdString();
    const bool knownPublicProtocol = std::ranges::any_of(
        agent::protocolDescriptors(),
        [&requested](const agent::ProtocolDescriptor& descriptor) {
            return descriptor.publicCatalogCode == requested;
        });
    if (!knownPublicProtocol) {
        routePreferenceError_ = QStringLiteral("invalid_protocol");
        publishConnectionChange();
        return false;
    }

    const QString previousPin = managedProtocolPin_;
    managedProtocolPin_ = normalized;
    if (!applyManagedProtocolConstraint()) {
        managedProtocolPin_ = previousPin;
        (void)applyManagedProtocolConstraint();
        routePreferenceError_ = QStringLiteral("no_eligible_candidate");
        publishConnectionChange();
        return false;
    }
    routePreferenceError_.clear();
    (void)applyStandbyCandidateConstraint();
    if (previousPin != managedProtocolPin_) emit clientLifecycleChanged();
    publishConnectionChange();
    return true;
}

bool ClientOrchestrator::setEntryPool(const QStringList& entryCodes)
{
    if (runtimeIntent_ && !std::exchange(runtimeSelectionMutation_, false)) {
        routePreferenceError_ = QStringLiteral("operation_admission_required");
        publishConnectionChange();
        return false;
    }
    if (poolSourceActive_ || poolConnectionPending() || state() != failover::ConnectionState::Disconnected) {
        routePreferenceError_ = QStringLiteral("connection_locked");
        publishConnectionChange();
        return false;
    }

    std::unordered_set<std::string> requested;
    for (const QString& code : entryCodes) {
        const std::string trimmed = code.trimmed().toStdString();
        if (trimmed.empty()) {
            continue;
        }
        // Only entries of the active signed plan can be selected.
        if (std::ranges::none_of(candidates_, [&trimmed](const auto& candidate) {
                return candidate.entryCode == trimmed;
            })) {
            routePreferenceError_ = QStringLiteral("unknown_entry");
            publishConnectionChange();
            return false;
        }
        requested.insert(trimmed);
    }

    auto previousPool = std::move(entryPool_);
    entryPool_ = std::move(requested);
    if (!applyManagedProtocolConstraint()) {
        entryPool_ = std::move(previousPool);
        routePreferenceError_ = QStringLiteral("no_eligible_candidate");
        publishConnectionChange();
        return false;
    }
    routePreferenceError_.clear();
    (void)applyStandbyCandidateConstraint();
    if (previousPool != entryPool_) emit clientLifecycleChanged();
    publishConnectionChange();
    return true;
}

bool ClientOrchestrator::disconnectForReconnect()
{
    // This is an internal replacement, never an explicit owner Release.
    // Keep the reconnect distinct from stopping(): Stop during either nested
    // event loop must queue the real release and supersede this replacement.
    if (reconnectTeardownInProgress_ || pendingProtectedReconnectRequest_ ||
        (protectionController_ && protectionController_->busy())) {
        routePreferenceError_ = QStringLiteral("connection_locked");
        return false;
    }
    // DNS/policy, exit and protocol replacements can run before the next
    // health/status tick. Another client's Stop must retire their old intent
    // before this path creates a retained reconnect epoch.
    if (reconcileServiceReleaseBeforeRecovery()) return false;
    reconnectTeardownInProgress_ = true;
    struct Finish {
        ClientOrchestrator& controller;
        ~Finish() { controller.reconnectTeardownInProgress_ = false; }
    } finish{*this};
    const auto generation = splitTunnelUpdateGeneration_;
    const bool wasConnectionRequested = connectionRequested_;
    const auto authority = connectionAuthority_;
    protectedReconnectEpoch_.reset();
    pendingProtectedReconnectRequest_.reset();
    protectedReconnectMode_ = protectionController_ && protectionController_->mode() == QStringLiteral("normal")
        ? agent::protection::ProtectionMode::Normal
        : protectionController_ && protectionController_->mode() == QStringLiteral("strict")
            ? agent::protection::ProtectionMode::Strict : agent::protection::ProtectionMode::NoBlocking;
    protectedReconnectOrigin_ = {diagnosticsCoreEpoch_, core_->activeGeneration()};
    ++requestGeneration_;
    healthTimer_.stop();
    if (!emittingFromCore_) emit connectionChanged();
    if (!sessionControlClientFactory_) {
        protectedReconnectPending_ = true;
        (void)runRuntimeConnectionWork([&] { core_->disconnectProtected(); });
        (void)applyQueuedStop();
        updateHealthPolling();
        return state() == failover::ConnectionState::Disconnected;
    }
    // An applied disconnect with a lost reply is still protected replacement
    // intent. Health reconciliation must never turn that ambiguity into Release.
    protectedReconnectPending_ = true;
    core_->retainProtectionForReconnect();
    struct Outcome {
        bool confirmed{false};
        agent::ProtectionSnapshot snapshot;
        std::optional<ProtectedReconnectRequest> request;
        std::optional<agent::protection::Generation> epoch;
        bool externalRelease{false};
    };
    Outcome result;
    const bool runtimeControlConfirmed = runRuntimeControlNative("protected_reconnect", true, [&] {
        result = runAgentCall([this, authority] {
        const diagnostics::RequestPurposeScope purpose(diagnostics::RecoveryRequestPurpose);
        const diagnostics::RequestDeadlineScope deadline(diagnostics::SpanClock::now() + 5s);
        Outcome outcome;
        try {
            auto client = sessionControlClientFactory_();
            if (!client) return outcome;
            auto snapshot = client->protectionStatus();
            const auto suffix = QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
            for (unsigned attempt = 0U; attempt < 3U; ++attempt) {
                // A prior reply can predate another client's Stop. Only its
                // durable watermark revokes our original request: startup
                // recovery also opens a newer generation before restoring it.
                if (authority && newerObservedOwnerStop(snapshot, *authority)) {
                    outcome.snapshot = snapshot;
                    outcome.externalRelease = true;
                    return outcome;
                }
                if (!snapshot.available || !agent::validProtectionSnapshot(snapshot) ||
                    snapshot.generation.value == (std::numeric_limits<std::uint64_t>::max)()) return outcome;
                outcome.request = ProtectedReconnectRequest{.mutation = {.expected = snapshot.generation},
                    .idempotencyKey = "protected-reconnect:" + suffix + ":" + std::to_string(attempt)};
                agent::ProtectionSnapshot disconnected;
                // An unavailable reply cannot authorize a new key/deadline.
                // Replay exactly the issued mutation and its durable receipt.
                for (unsigned replyAttempt = 0U; replyAttempt < 3U; ++replyAttempt) {
                    try {
                        disconnected = client->mutateProtection(agent::ProtectionOperation::DisconnectProtected,
                            outcome.request->mutation, outcome.request->idempotencyKey);
                    } catch (...) { disconnected = {}; }
                    if (client->protectionMutationCapabilityRefused()) {
                        outcome.request.reset();
                        return outcome;
                    }
                    if (disconnected.available && agent::validProtectionSnapshot(disconnected)) break;
                }
                if (!disconnected.available || !agent::validProtectionSnapshot(disconnected)) {
                    // acceptedPersist advances one generation. This candidate
                    // is not authority: the service authenticates its exact
                    // retained epoch before exposing a reconnect observation.
                    auto epoch = outcome.request->mutation.expected;
                    ++epoch.value;
                    disconnected = client->protectionStatusForReconnect(epoch);
                    if (!disconnected.available || !agent::validProtectionSnapshot(disconnected) ||
                        disconnected.error != agent::protection::ProtectionError::None ||
                        disconnected.generation.machineSessionId != epoch.machineSessionId ||
                        disconnected.generation.value < epoch.value) return outcome;
                    outcome.epoch = epoch; // Authenticated exact-epoch lane accepted the candidate.
                } else if (disconnected.error == agent::protection::ProtectionError::StaleGeneration ||
                    disconnected.error == agent::protection::ProtectionError::MachineBusy) {
                    outcome.request.reset();
                    snapshot = client->protectionStatus();
                    continue;
                }
                if (disconnected.reconnectEpoch &&
                    disconnected.reconnectEpoch->machineSessionId == outcome.request->mutation.expected.machineSessionId &&
                    disconnected.reconnectEpoch->value > outcome.request->mutation.expected.value)
                    outcome.epoch = disconnected.reconnectEpoch;
                if (!outcome.epoch && disconnected.error == agent::protection::ProtectionError::None) {
                    auto candidate = outcome.request->mutation.expected;
                    ++candidate.value;
                    const auto observed = client->protectionStatusForReconnect(candidate);
                    if (observed.available && agent::validProtectionSnapshot(observed) &&
                        observed.error == agent::protection::ProtectionError::None &&
                        observed.generation.machineSessionId == candidate.machineSessionId && observed.generation.value >= candidate.value) {
                        outcome.epoch = candidate;
                        disconnected = observed;
                    }
                }
                using namespace agent::protection;
                const bool retained = disconnected.mode == ProtectionMode::NoBlocking
                    ? disconnected.phase == ProtectionPhase::IdleOpen
                    : disconnected.phase == ProtectionPhase::DisconnectedProtected &&
                        disconnected.observed == agent::ProtectionObservation::Protected;
                outcome.confirmed = disconnected.available && agent::validProtectionSnapshot(disconnected) &&
                    disconnected.error == ProtectionError::None && retained && !disconnected.lanRestoreRequired && outcome.epoch.has_value();
                outcome.snapshot = disconnected;
                if (disconnected.error != ProtectionError::None &&
                    disconnected.generation == outcome.request->mutation.expected)
                    outcome.request.reset(); // Definitive refusal did not begin a reconnect epoch.
                return outcome;
            }
        } catch (...) { }
        return outcome;
        });
        return result.confirmed || result.externalRelease;
    });
    if (!runtimeControlConfirmed) result.confirmed = false;
    if (pendingNormalReconnectRelease_) {
        settleNormalReconnectRelease();
        return false;
    }
    // A queued user Stop must retire the service receipt through the ordinary
    // owner-release path; never adopt a stale protected receipt after it.
    if (generation != splitTunnelUpdateGeneration_ || pendingCommand_ == PendingCommand::Stop) {
        (void)applyQueuedStop();
        return state() == failover::ConnectionState::Disconnected;
    }
    if (result.externalRelease) {
        // No reconnect mutation was accepted. Restore the observation context
        // only long enough to retire the old GUI handles through the shared
        // read-only cleanup path, with the same receipt protection.
        protectedReconnectPending_ = false;
        connectionRequested_ = wasConnectionRequested;
        reconnectTeardownInProgress_ = false;
        (void)reconcileObservedServiceRelease(result.snapshot);
        return false;
    }
    if (result.request) {
        pendingProtectedReconnectRequest_ = result.request;
        auto candidateEpoch = result.request->mutation.expected;
        ++candidateEpoch.value;
        protectedReconnectEpoch_ = result.epoch.value_or(candidateEpoch);
    }
    if (!result.confirmed) {
        if (result.request && acceptNormalReconnectRelease(result.snapshot)) return false;
        // Old services keep their working tunnel. Only the epoch-bound lane
        // may confirm an ambiguous teardown, never ordinary cached status.
        if (!result.request) protectedReconnectPending_ = false;
        routePreferenceError_ = QStringLiteral("protection_reconnect_unsupported");
        connectionRequested_ = wasConnectionRequested;
        updateHealthPolling();
        return false;
    }
    pendingProtectedReconnectRequest_.reset();
    protectedReconnectPending_ = true;
    protectedReconnectMode_ = result.snapshot.mode;
    // The authenticated receipt identifies command 39 independently of
    // automatic Reattach and any mutations completed before a duplicate reply.
    protectedReconnectEpoch_ = result.epoch;
    const bool protectedState = result.snapshot.mode != agent::protection::ProtectionMode::NoBlocking;
    if (configuredAgent_) {
        auto* control = dynamic_cast<agent::ILocalAgentSessionControl*>(configuredAgent_.get());
        if (!control || !control->adoptProtectedDisconnect(result.snapshot)) return false;
    }
    if (!core_->adoptProtectedDisconnect(protectedState)) return false;
    serviceSessionPresent_ = false;
    serviceConnectionActive_ = false;
    serviceSessionUnadopted_ = false;
    serviceStopProtectionRetained_ = protectedState;
    serviceProtectionSuspended_ = false;
    serviceProtectionTransition_ = false;
    connectionFailure_.clear();
    otherVpnName_.clear();
    updateHealthPolling();
    return true;
}

bool ClientOrchestrator::reconnectWithEntryPool(const QStringList& entryCodes)
{
    if (runtimeIntent_ && !std::exchange(runtimeSelectionMutation_, false)) {
        routePreferenceError_ = QStringLiteral("operation_admission_required");
        publishConnectionChange();
        return false;
    }
    if (state() == failover::ConnectionState::Disconnected) return setEntryPool(entryCodes);
    const auto refuse = [this](const QString& error) {
        routePreferenceError_ = error;
        publishConnectionChange();
        return false;
    };
    if (poolSourceActive_ || poolConnectionPending() || stopping() || reentryBlocked())
        return refuse(QStringLiteral("connection_locked"));
    // Everything that can refuse the new connection is checked before the
    // working one is stopped.
    if (clientPolicyRestricted()) return refuse(QStringLiteral("client_policy_restricted"));
    std::unordered_set<std::string> requested;
    for (const QString& code : entryCodes) {
        const std::string trimmed = code.trimmed().toStdString();
        if (trimmed.empty()) continue;
        if (std::ranges::none_of(candidates_, [&trimmed](const auto& candidate) {
                return candidate.entryCode == trimmed;
            })) {
            return refuse(QStringLiteral("unknown_entry"));
        }
        requested.insert(trimmed);
    }
    {
        // The same protocol pin and exit constraint setEntryPool applies.
        auto current = std::exchange(entryPool_, requested);
        std::unordered_set<std::string> candidateIds;
        QString error;
        const bool eligible = eligibleCandidateIdsForConstraints(managedProtocolPin_, candidateIds, error);
        entryPool_ = std::move(current);
        if (!eligible) return refuse(QStringLiteral("no_eligible_candidate"));
    }
    // Same contract as reconnectWithProtocol: a Stop/Cancel pressed during
    // the teardown's nested loop wins over the reconnect.
    const auto reconnectGeneration = splitTunnelUpdateGeneration_;
    if (!disconnectForReconnect()) {
        if (pendingProtectedReconnectRequest_ && !runtimeIntent_)
            pendingReconnectRouteChange_ = [this, entryCodes] { (void)setEntryPool(entryCodes); };
        publishConnectionChange();
        return false;
    }
    // Reconnect even when the pool is refused, so the user keeps the
    // connection they had with the previous pool; the refusal stays visible.
    const bool applied = setEntryPool(entryCodes);
    if (splitTunnelUpdateGeneration_ != reconnectGeneration) return applied;
    startConnection(false);
    return applied;
}

void ClientOrchestrator::start()
{
    if (runtimeIntent_) { setHomeActionError(QStringLiteral("operation_admission_required")); return; }
    startConnection(true);
}

void ClientOrchestrator::startOnApplicationStartup()
{
    if (startupConnectBlocked() || desktopRestorePending()) return;
    if (ProtectionAuthorityRequiredForAdoption && desktopConnectionIntentEnabled_ &&
        sessionControlClientFactory_ && !startupProtectionObserved_) {
        const auto request = requestGeneration_;
        refreshServiceSession();
        if (request != requestGeneration_ || desktopOwnerStopPending_) return;
        if (!startupProtectionObserved_) {
            pendingStartupConnect_ = request;
            return;
        }
        if (!canStart()) return;
    }
    if (homeActionErrorCode_ == QStringLiteral("startup_reconnect_profile_expired")) return;
    start();
}

void ClientOrchestrator::startConnection(const bool explicitStart)
{
    if (runtimeIntent_ && !runtimeIntentCurrent()) return;
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "DevourVpn",
        "code=454 event=start_requested can_start=%u blockers=%u",
        canStart() ? 1U : 0U, startBlockers());
    // A valid profile may precede the initial asynchronous network/lease
    // admission. A user action explicitly refreshes that local admission.
    if (awaitingConfiguredAgent_ && clientProfileReady() && !reentryBlocked()) {
        handleClientLifecycleChange();
        pollNetworkChanges();
    }
#endif
    if (applicationResetBusy_) { traceConnectCommand(1U, "application_reset_busy"); return; }
    if (serviceReconnectPending_) { traceConnectCommand(2U, ServiceReconnectPendingCode); return; }
    if (stopping() || serviceStopCleanupPending() || poolConnectionPending()) { traceConnectCommand(3U, "connection_operation_pending"); return; }
#if defined(__linux__) && !defined(__ANDROID__)
    if (reconcileExternalLinuxDesktopStop()) return;
    if (explicitStart && desktopConnectionIntentEnabled_ && !connectionRequested_ && !desktopConnectionIntentToRestore_)
        linuxDesktopStopSerial_ = currentLinuxDesktopStopSerial();
#endif
    if (explicitStart && !runtimeIntent_ && ProtectionAuthorityRequiredForAdoption &&
        sessionControlClientFactory_ && !connectionRequested_) {
        setDesktopOwnerStopPending(false);
        connectionRequested_ = true;
        desktopIntentNeedsAuthority_ = true;
        rememberDesktopConnectionIntent();
        updateConnectionIntentRetry();
    }
    // Ready is local profile authority. Before a new Connect, the first
    // background discovery must adopt any tunnel the service already owns.
    if (sessionControlClientFactory_ && !initialServiceDiscoveryFinished_) { traceConnectCommand(2U, "service_discovery_pending"); return; }
    if (ownLocalNetworkRouteBarrier()) {if(ownLocalNetworkRoutesRejected_ && ownLocalNetworkRestageKey_.isEmpty()) retry();return;}
    splitTunnelExplicitStop_ = false;
    const bool retryingCleanup = serviceStopConfirmationExhausted_;
    serviceStopConfirmationAttempts_ = 0U;
    serviceStopConfirmationExhausted_ = false;
    if (retryingCleanup) {
        serviceProtectionSuspended_ = false;
        serviceProtectionTransition_ = false;
    }
    refreshSplitTunnelPolicy();
    if (!poolSourceActive_) clientLifecycle_->revalidateProvisioningAfterEvent();
    if (!hasForeignVpnConflict()) clearHomeActionError();
    homeConnectionActionPending_ = true;
    updateLocalPolling();
    diagnostics::record(diagnostics::Event::ConnectionCommand, {
        {diagnostics::Field::Command, 1},
        {diagnostics::Field::Ready, !awaitingConfiguredAgent_},
    });
    if (awaitingConfiguredAgent_) {
        traceConnectCommand(4U, clientProfileReady() ? "service_unavailable" : "activation_required");
        homeConnectionActionPending_ = false;
        setHomeActionError(clientProfileReady()
            ? QStringLiteral("service_unavailable") : QStringLiteral("activation_required"));
        updateLocalPolling();
        return;
    }
    // A service call is still running off the UI thread: apply this once it
    // returns, never re-enter the controller underneath it.
    if (reentryBlocked()) {
        traceConnectCommand(0U, "start_queued");
        pendingStartExplicit_ = explicitStart || (pendingCommand_ == PendingCommand::Start && pendingStartExplicit_);
        queueCommand(PendingCommand::Start);
        return;
    }
    performStart(explicitStart);
}

void ClientOrchestrator::performStart(const bool explicitStart)
{
    if (serviceReconnectPending_) return;
    if (runtimeIntent_ && !runtimeIntentCurrent()) return;
#if defined(__linux__) && !defined(__ANDROID__)
    if (reconcileExternalLinuxDesktopStop()) return;
#endif
    if (requestedPoolKeyNeedsStaging()) {
        updateConnectionIntentRetry();
        return;
    }
    if (runtimeIntent_ && explicitStart && !prepareRuntimeStart()) return;
    if (explicitStart) serviceRecoveryRequest_.reset();
    if (!explicitStart && core_->activeCandidate() && reconcileServiceReleaseBeforeRecovery()) return;
    invalidateReleaseObservation();
    mobileServiceAdoptionAllowed_ = true;
    if (sessionControlClientFactory_ && !initialServiceDiscoveryFinished_) {
        traceConnectCommand(2U, "service_discovery_pending");
        homeConnectionActionPending_ = false;
        return;
    }
    // The initial discovery still has first claim on a service-owned path.
    // After admission, this explicit request owns the retry and persistence.
    if (explicitStart) desktopConnectionIntentToRestore_.reset();
    if (desktopIntentNeedsAuthority_) {
        // This is user intent even when the current underlay/admission gate
        // cannot yet admit a tunnel. A later retry uses the same owner fence.
        if (!captureInitialProtectionBaseline()) return;
        desktopIntentNeedsAuthority_ = false;
        connectionRequested_ = true;
        rememberDesktopConnectionIntent();
    }
    if (clientPolicyRestricted()) {
        traceConnectCommand(5U, "client_policy_restricted");
        homeConnectionActionPending_ = false;
        setHomeActionError(QStringLiteral("connect_failed"));
        publishConnectionChange(); return;
    }
    connectionFailure_.clear();
    if (explicitStart) clientLifecycle_->returnToRequiredExit(true);
    // A required exit that cannot be used yet keeps the request: the core
    // waits without a tunnel and connects once the exit is available.
    if (exitConstraintPending_ && !applyPendingExitConstraint() && !exitConstraint_.required) {
        traceConnectCommand(6U, "exit_constraint_unavailable");
        homeConnectionActionPending_ = false;
        setHomeActionError(QStringLiteral("connect_failed"));
        publishConnectionChange();
        return;
    }
    // Two VPNs that both take all traffic cut each other off: Devour's guard
    // blocks the other tunnel, and Devour's own packets would travel inside
    // it. Say which one is in the way instead of losing the internet.
    if (refreshForeignVpnConflict()) {
        traceConnectCommand(7U, "other_vpn");
        homeConnectionActionPending_ = false;
        if (!hasForeignVpnConflict()) setHomeActionError(QStringLiteral("other_vpn"));
        if (core_->activeCandidate())
            (void)runRuntimeConnectionWork([&] { core_->onForeignVpnDetected(); });
        updateHealthPolling();
        publishConnectionChange();
        return;
    }
    if (adoptMobileServiceSession()) {
        (void)runRuntimeConnectionWork([&] { core_->pollHealth(); });
        homeConnectionActionPending_ = false;
        updateHealthPolling();
        publishConnectionChange();
        if (forbiddenExitActive()) QTimer::singleShot(0, this, &ClientOrchestrator::handleClientLifecycleChange);
        return;
    }
#if defined(__ANDROID__)
    if (reconcileMobileServiceUserStop()) {
        homeConnectionActionPending_ = false;
        // Connect and Connect on start are the user's own request; a retry is not.
        if (!explicitStart) return;
        auto* mobile = dynamic_cast<agent::mobile::IMobileVpnSessionControl*>(configuredAgent_.get());
        if (mobile) runAgentCall([&] { mobile->clearServiceUserStop(); });
        if (applyQueuedStop()) return;
    }
#endif
    if (!configureMobileServiceFailover()) {
        homeConnectionActionPending_ = false;
        setHomeActionError(QStringLiteral("connect_failed"));
        publishConnectionChange();
        return;
    }
    // While the required exit is missing only those requests can bring it back.
    clientLifecycle_->setConnectionProofPending(!waitingForRequiredExit());
    if (explicitStart && !(ProtectionAuthorityRequiredForAdoption && sessionControlClientFactory_ && !runtimeIntent_) &&
        !captureInitialProtectionBaseline()) {
        clientLifecycle_->setConnectionProofPending(false);
        return;
    }
    if (explicitStart && configuredPersistentCore_ && !core_->activeCandidate() &&
        failoverPersistenceRuntime_ && failoverPersistenceRuntime_->valid()) {
        // A Stop observer can consume the return notification while retiring
        // the old request. Refresh underlay for this new explicit Start so it
        // does not wait forever on the core's previously offline snapshot.
        core_->retireAutomaticRecovery();
        const auto scope = failoverPersistenceRuntime_->networkScopeProvider->currentScope();
        if (scope.status == failover::NetworkScopeStatus::Available) core_->onNetworkChanged(scope.scopeId);
        else core_->waitForNetwork();
        if (applyQueuedStop()) return;
    }
    ++requestGeneration_;
    const bool resuming = !explicitStart && connectionRequested_;
    connectionRequested_ = true;
    rememberDesktopConnectionIntent();
    // Selecting/Connecting reach QML through the core's state observer
    // before its first blocking call, so Cancel is offered while it runs.
    traceConnectCommand(0U, "start_dispatch");
    clientLifecycle_->setConnectionProofPending(!waitingForRequiredExit());
    (void)runRuntimeConnectionWork([&] {
        if (resuming) core_->resumeAutomaticRecovery();
        else core_->connect();
    });
    diagnostics::DiagnosticSpan firstHealth(diagnostics::SpanPhase::ConnectToFirstHealth);
    if (applyQueuedStop()) {
        return;
    }
    if (!ProtectionAuthorityRequiredForAdoption && !otherVpnName_.isEmpty() && protectedReconnectPending_)
        disconnectForForeignVpn();
    firstHealth.finish();
    (void)runRuntimeConnectionWork([&] { core_->pollHealth(); });
    if (applyQueuedStop()) {
        return;
    }
    updateHealthPolling();
    publishConnectionChange();
}

void ClientOrchestrator::stop()
{
#if defined(__linux__) && !defined(__ANDROID__)
    linuxStartupConnectStopped_ = true;
#endif
    if (serviceStopCleanupPending()) return;
    setDesktopOwnerStopPending(true);
    cancelExitSwitch();
    if (runtimeIntent_ && !runtimeStopDispatch_) {
        (void)revokeRuntimeIntent(client_runtime::RuntimeOperationKind::Stop);
    }
    serviceRecoveryRequest_.reset();
    invalidateReleaseObservation();
    clientLifecycle_->setConnectionProofPending(false);
    mobileServiceAdoptionAllowed_ = false;
    protectedReconnectPending_ = false;
    protectedReconnectEpoch_.reset();
    pendingProtectedReconnectRequest_.reset();
    poolConnectRequested_ = false;
    connectionRequested_ = false;
    clearDesktopConnectionIntent();
    ownLocalNetworkRestartRequested_=false;
    ownLocalNetworkRestageKey_.clear();
    ownLocalNetworkRestageTimer_.stop();
    ++ownLocalNetworkRestageGeneration_;
    // The user's Stop always cancels an internal split-tunnel restart, even
    // when that restart's own teardown is the Stop already running.
    splitTunnelExplicitStop_ = true;
    ++splitTunnelUpdateGeneration_;
    splitTunnelRestartPending_ = false;
    splitTunnelStopStarted_ = false;
    splitTunnelUpdateTimer_.stop();
    splitTunnelRestartDeadline_.reset();
    diagnostics::record(diagnostics::Event::ConnectionCommand, {
        {diagnostics::Field::Command, 2},
    });
    // A Stop already queued or running (e.g. a tray Disconnect meanwhile)
    // needs no second one: that would renew the confirmation budget and skip
    // the retry backoff.
    if (stopping()) return;
#if defined(__linux__) && !defined(__ANDROID__)
    linuxExplicitStopPending_ = !ownerStopDeadline_;
    linuxNetworkRestoreResult_.reset();
#endif
    serviceStopConfirmationAttempts_ = 0U;
    serviceStopConfirmationExhausted_ = false;
    if (ProtectionAuthorityRequiredForAdoption && desktopConnectionIntentEnabled_ && sessionControlClientFactory_) {
        // Owner Release uses an independent control lane and can fence an
        // older Connect without waiting for that operation's local reply.
        desktopOwnerStopNeedsDispatch_ = true;
        performStop();
        return;
    }
    if (serviceProtectionSuspended_ && !agentCallInFlight() && !emittingFromCore_) {
        performStop();
        return;
    }
    if (reentryBlocked() && !(desktopOwnerStopPending_ && !reconnectTeardownInProgress_ &&
        !agentCallInFlight() && !emittingFromCore_)) {
        queueCommand(PendingCommand::Stop);
        // Show "Stopping" at once: the cancellation below pumps a nested loop.
        if (!emittingFromCore_) emit connectionChanged();
        cancellationRetryTimer_.start();
        cancelPendingServiceConnect();
        return;
    }
    performStop();
}

void ClientOrchestrator::cancelExitSwitch()
{
    clientLifecycle_->cancelExitSwitch();
}

void ClientOrchestrator::setOwnerStopDeadline(const std::chrono::steady_clock::time_point deadline)
{
    if (!ownerStopDeadline_) ownerStopDeadline_ = deadline;
}

void ClientOrchestrator::setSessionControlClientFactory(SessionControlClientFactory factory)
{
    // Installed once, before any IPC. Each explicit control operation owns a
    // separate transport rather than sharing another worker's mutable client.
    if (factory && !sessionControlClientFactory_)
        sessionControlClientFactory_ = std::move(factory);
    if (!clientLifecycle_->configured() || lifecycleBootstrapFinished_)
        startServiceSessionDiscovery();
}

void ClientOrchestrator::enableDesktopConnectionIntent(const QString& settingsFile)
{
    desktopConnectionIntentEnabled_ = true;
    desktopConnectionIntentSettingsFile_ = settingsFile;
    const auto settings = settingsFile.isEmpty() ? std::make_unique<QSettings>()
        : std::make_unique<QSettings>(settingsFile, QSettings::IniFormat);
    const auto ownerStop = settings->value(QString::fromLatin1(DesktopOwnerStopPendingKey));
    desktopOwnerStopAcknowledged_ = ownerStop.toString() == QString::fromLatin1(DesktopOwnerStopAccepted) ||
        ownerStop.toString() == QString::fromLatin1(DesktopOwnerStopAcknowledged);
    desktopOwnerStopPending_ = desktopOwnerStopAcknowledged_ || ownerStop.toBool();
    desktopOwnerStopNeedsDispatch_ = desktopOwnerStopPending_ && !desktopOwnerStopAcknowledged_;
    if (desktopOwnerStopPending_) {
        // An older GUI may have left both records. Stop takes precedence.
        settings->remove(QString::fromLatin1(DesktopConnectionIntentKey));
        settings->sync();
        serviceDisconnectError_ = DisconnectError::Unconfirmed;
        setHomeActionError(QStringLiteral("service_stop_unconfirmed"));
    }
#if defined(__linux__) && !defined(__ANDROID__)
    settings->sync();
    linuxDesktopStopSerial_ = settings->value(QString::fromLatin1(LinuxDesktopStopSerialKey)).toString();
#endif
    auto record = settings->value(QString::fromLatin1(DesktopConnectionIntentKey)).toMap();
#if defined(__linux__) && !defined(__ANDROID__)
    if (record.value(QStringLiteral("ownerStopSerial")).toString() != linuxDesktopStopSerial_)
        record.clear();
#endif
    DesktopConnectionIntent intent{
        .profileId = record.value(QStringLiteral("profile")).toString(),
        .deviceId = record.value(QStringLiteral("device")).toString(),
        .poolKey = record.value(QStringLiteral("poolKey")).toString(),
    };
#if defined(__linux__) && !defined(__ANDROID__)
    intent.protocolPin = record.value(QStringLiteral("protocolPin")).toString();
    intent.entries = record.value(QStringLiteral("entries")).toStringList();
    intent.exitRegion = record.value(QStringLiteral("exitRegion")).toString();
    intent.lastCandidate = record.value(QStringLiteral("lastCandidate")).toString();
#endif
    if (!desktopOwnerStopPending_ && (!intent.poolKey.isEmpty() ||
        (!intent.profileId.isEmpty() && !intent.deviceId.isEmpty()))) {
        agent::protection::Generation authority;
        const auto machine = record.value(QStringLiteral("machine")).toByteArray();
        bool validGeneration = false;
        authority.value = record.value(QStringLiteral("generation")).toULongLong(&validGeneration);
        if (validGeneration && machine.size() == static_cast<qsizetype>(authority.machineSessionId.size())) {
            std::memcpy(authority.machineSessionId.data(), machine.constData(), authority.machineSessionId.size());
            intent.authority = authority;
        }
        desktopConnectionIntentToRestore_ = std::move(intent);
    }
    updateConnectionIntentRetry();
}

bool ClientOrchestrator::desktopRestorePending() const noexcept
{
    return ProtectionAuthorityRequiredForAdoption && desktopConnectionIntentToRestore_.has_value() &&
        !connectionRequested_;
}

bool ClientOrchestrator::discardPendingDesktopRestore()
{
    if (!desktopRestorePending()) return false;
    ++requestGeneration_;
    pendingStartupConnect_.reset();
    clearDesktopConnectionIntent();
    updateConnectionIntentRetry();
    return true;
}

void ClientOrchestrator::cancelDesktopRestore()
{
    if (discardPendingDesktopRestore()) publishConnectionChange();
}

#if defined(__linux__) && !defined(__ANDROID__)
QString ClientOrchestrator::currentLinuxDesktopStopSerial() const
{
    const auto settings = desktopConnectionIntentSettingsFile_.isEmpty() ? std::make_unique<QSettings>()
        : std::make_unique<QSettings>(desktopConnectionIntentSettingsFile_, QSettings::IniFormat);
    settings->sync();
    return settings->value(QString::fromLatin1(LinuxDesktopStopSerialKey)).toString();
}

bool ClientOrchestrator::reconcileExternalLinuxDesktopStop()
{
    if (!desktopConnectionIntentEnabled_ || runtimeIntent_ || desktopOwnerStopPending_ ||
        (!connectionRequested_ && !desktopConnectionIntentToRestore_ && !poolConnectRequested_ &&
            !homeConnectionActionPending_ && !serviceConnectionActive_ && !core_->activeCandidate())) return false;
    const auto serial = currentLinuxDesktopStopSerial();
    if (serial.isEmpty() || serial == linuxDesktopStopSerial_) return false;

    // The local Stop fences all older continuations immediately. Native
    // teardown still requires a current authenticated service observation.
    linuxDesktopStopSerial_ = serial;
    linuxExternalStopObserved_ = true;
    linuxDesktopStopRetryNotBefore_ = {};
    setDesktopOwnerStopPending(true);
    clearDesktopConnectionIntent();
    ++requestGeneration_;
    connectionRequested_ = false;
    poolConnectRequested_ = false;
    serviceRecoveryRequest_.reset();
    protectedReconnectPending_ = false;
    protectedReconnectEpoch_.reset();
    pendingProtectedReconnectRequest_.reset();
    ++splitTunnelUpdateGeneration_;
    splitTunnelRestartPending_ = false;
    splitTunnelUpdateTimer_.stop();
    homeConnectionActionPending_ = false;
    core_->retireAutomaticRecovery();
    healthTimer_.stop();
    updateConnectionIntentRetry();
    QTimer::singleShot(0, this, &ClientOrchestrator::refreshPendingDesktopOwnerStop);
    return true;
}

void ClientOrchestrator::restoreLinuxDesktopConnectionIntent()
{
    if (!desktopConnectionIntentToRestore_ || runtimeIntent_ || linuxAgentRecoveryAvailable_) return;
    if (reconcileExternalLinuxDesktopStop()) return;
    const auto& saved = *desktopConnectionIntentToRestore_;
    if (!saved.poolKey.isEmpty()) {
        if (!keyPool_ || !keyPool_->available() || keyPool_->serverIdForKey(saved.poolKey).isEmpty()) return;
        linuxDesktopRestagePoolKey_ = true;
    } else {
        if (awaitingConfiguredAgent_ || !configuredProfile_ || clientLifecycle_->busy() ||
            (linuxDesktopRestageProfile_ && !lifecycleBootstrapFinished_) ||
            configuredProfile_->profileId != saved.profileId.toStdString() ||
            configuredProfile_->deviceId != saved.deviceId.toStdString() ||
            (!saved.exitRegion.isEmpty() && configuredExitRegion_ != saved.exitRegion.toStdString())) return;
        auto priorEntries = std::move(entryPool_);
        entryPool_.clear();
        for (const auto& entry : saved.entries) {
            const auto code = entry.toStdString();
            if (std::ranges::any_of(candidates_, [&code](const auto& candidate) {
                    return candidate.entryCode == code;
                })) entryPool_.emplace(code);
        }
        const auto priorPin = std::exchange(managedProtocolPin_, saved.protocolPin);
        if (!applyManagedProtocolConstraint()) {
            entryPool_ = std::move(priorEntries);
            managedProtocolPin_ = priorPin;
            setHomeActionError(QStringLiteral("saved_connection_route_unavailable"));
            return;
        }
        (void)applyStandbyCandidateConstraint();
        core_->restoreLastGoodCandidate(saved.lastCandidate.toStdString());
    }
    linuxDesktopRestageProfile_ = false;
    requestedPoolKey_ = saved.poolKey;
    desktopConnectionIntentToRestore_.reset();
    connectionRequested_ = true;
    ++requestGeneration_;
    QTimer::singleShot(0, this, &ClientOrchestrator::retryConnectionIntent);
}
#endif

bool ClientOrchestrator::requestedPoolKeyNeedsStaging() const
{
    // A previous key can still have a perfectly usable but unrelated core.
    if (runtimeIntent_ || !connectionRequested_ || requestedPoolKey_.isEmpty()) return false;
#if defined(__linux__) && !defined(__ANDROID__)
    if (linuxDesktopRestagePoolKey_) return true;
#endif
    return !poolSourceActive_ || selectedPoolKeyId_ != requestedPoolKey_ ||
        !configuredProfile_ || !configuredAgent_;
}

void ClientOrchestrator::rememberDesktopConnectionIntent(const QString& pendingPoolKey)
{
    if (!desktopConnectionIntentEnabled_ || !connectionRequested_ || desktopOwnerStopPending_) return;
    // Stop clears the request, but Home can start the still-selected local profile.
    const QString poolKey = !pendingPoolKey.isEmpty() ? pendingPoolKey
        : !requestedPoolKey_.isEmpty() ? requestedPoolKey_
        : poolSourceActive_ ? selectedPoolKeyId_ : QString{};
    const auto profile = configuredProfile_ ? configuredProfile_ : clientLifecycle_->connectionProfile();
    if (!profile && poolKey.isEmpty()) return;
    QVariantMap record{{QStringLiteral("poolKey"), poolKey}};
    if (profile) {
        record.insert(QStringLiteral("profile"), QString::fromStdString(profile->profileId));
        record.insert(QStringLiteral("device"), QString::fromStdString(profile->deviceId));
    }
    if (connectionAuthority_ && !desktopIntentNeedsAuthority_) {
        const auto& authority = *connectionAuthority_;
        record.insert(QStringLiteral("machine"), QByteArray(
            reinterpret_cast<const char*>(authority.machineSessionId.data()), authority.machineSessionId.size()));
        record.insert(QStringLiteral("generation"), QVariant::fromValue<qulonglong>(authority.value));
    }
    const auto settings = desktopConnectionIntentSettingsFile_.isEmpty() ? std::make_unique<QSettings>()
        : std::make_unique<QSettings>(desktopConnectionIntentSettingsFile_, QSettings::IniFormat);
#if defined(__linux__) && !defined(__ANDROID__)
    settings->sync();
    if (settings->value(QString::fromLatin1(LinuxDesktopStopSerialKey)).toString() != linuxDesktopStopSerial_) {
        QTimer::singleShot(0, this, &ClientOrchestrator::retryConnectionIntent);
        return;
    }
    record.insert(QStringLiteral("ownerStopSerial"), linuxDesktopStopSerial_);
    if (poolKey.isEmpty()) {
        record.insert(QStringLiteral("protocolPin"), managedProtocolPin_);
        QStringList entries;
        for (const auto& entry : entryPool_) entries.append(QString::fromStdString(entry));
        entries.sort();
        record.insert(QStringLiteral("entries"), entries);
        record.insert(QStringLiteral("exitRegion"), QString::fromStdString(configuredExitRegion_));
        const auto previous = settings->value(QString::fromLatin1(DesktopConnectionIntentKey)).toMap();
        if (online()) record.insert(QStringLiteral("lastCandidate"), activeCandidateId());
        else if (previous.value(QStringLiteral("profile")) == record.value(QStringLiteral("profile")) &&
            previous.value(QStringLiteral("device")) == record.value(QStringLiteral("device")))
            record.insert(QStringLiteral("lastCandidate"), previous.value(QStringLiteral("lastCandidate")));
    }
#endif
    settings->setValue(QString::fromLatin1(DesktopConnectionIntentKey), record);
    settings->sync();
}

void ClientOrchestrator::clearDesktopConnectionIntent(const bool includeDesktopSettings,
    [[maybe_unused]] const QString& externalStopSerial)
{
    desktopIntentNeedsAuthority_ = false;
    requestedPoolKey_.clear();
    pendingReconnectRouteChange_ = {};
    desktopConnectionIntentToRestore_.reset();
#if defined(__linux__) && !defined(__ANDROID__)
    linuxDesktopRestageProfile_ = false;
    linuxDesktopRestagePoolKey_ = false;
#endif
    if (!includeDesktopSettings && (!desktopConnectionIntentEnabled_ || desktopOwnerStopPending_)) return;
    const auto settings = desktopConnectionIntentSettingsFile_.isEmpty() ? std::make_unique<QSettings>()
        : std::make_unique<QSettings>(desktopConnectionIntentSettingsFile_, QSettings::IniFormat);
    settings->remove(QString::fromLatin1(DesktopConnectionIntentKey));
#if defined(__linux__) && !defined(__ANDROID__)
    if (!externalStopSerial.isEmpty())
        settings->setValue(QString::fromLatin1(LinuxDesktopStopSerialKey), externalStopSerial);
#endif
    settings->sync();
}

void ClientOrchestrator::setDesktopOwnerStopPending(const bool pending, const bool cleanupAccepted, const bool acknowledged)
{
    const bool stopAcknowledged = cleanupAccepted || acknowledged;
    if (!desktopConnectionIntentEnabled_ ||
        (desktopOwnerStopPending_ == pending && desktopOwnerStopCleanupPending_ == cleanupAccepted &&
         desktopOwnerStopAcknowledged_ == stopAcknowledged)) return;
    desktopOwnerStopPending_ = pending;
    desktopOwnerStopCleanupPending_ = cleanupAccepted;
    desktopOwnerStopAcknowledged_ = stopAcknowledged;
#if defined(__linux__) && !defined(__ANDROID__)
    if (!pending) linuxExternalStopObserved_ = false;
#endif
    if (!pending) desktopOwnerStopCleanup_ = agent::OwnerStopCleanup::None;
    if (!pending || stopAcknowledged) desktopOwnerStopNeedsDispatch_ = false;
    const auto settings = desktopConnectionIntentSettingsFile_.isEmpty() ? std::make_unique<QSettings>()
        : std::make_unique<QSettings>(desktopConnectionIntentSettingsFile_, QSettings::IniFormat);
    if (cleanupAccepted) settings->setValue(QString::fromLatin1(DesktopOwnerStopPendingKey),
        QString::fromLatin1(DesktopOwnerStopAccepted));
    else if (acknowledged) settings->setValue(QString::fromLatin1(DesktopOwnerStopPendingKey),
        QString::fromLatin1(DesktopOwnerStopAcknowledged));
    else if (pending) settings->setValue(QString::fromLatin1(DesktopOwnerStopPendingKey), true);
    else settings->remove(QString::fromLatin1(DesktopOwnerStopPendingKey));
    // Persist the revocation and the unfinished service handoff together
    // before dispatching Release. A lost reply leaves enough state to resume Stop.
    if (pending) settings->remove(QString::fromLatin1(DesktopConnectionIntentKey));
    settings->sync();
}

void ClientOrchestrator::acceptPendingDesktopOwnerStop()
{
    setDesktopOwnerStopPending(true, true);
    // The authenticated open status settles discovery. The Stop watermark
    // still fences old work until the service can admit a fresh connection.
    initialServiceDiscoveryFinished_ = true;
    serviceProtectionSuspended_ = true;
    serviceProtectionTransition_ = true;
    serviceConnectionActive_ = false;
    homeConnectionActionPending_ = false;
    healthTimer_.stop();
    emit homeActionErrorChanged();
    publishConnectionChange();
}

void ClientOrchestrator::refreshPendingDesktopOwnerStop()
{
    if (desktopOwnerStopStatusInFlight_ || ownerReleaseInFlight_ || stopping()) return;
    const auto factory = sessionControlClientFactory_;
    if (!factory) return;
    const auto request = requestGeneration_;
#if defined(__linux__) && !defined(__ANDROID__)
    const auto now = std::chrono::steady_clock::now();
    if (reconnectTeardownInProgress_ || agentCallInFlight() || emittingFromCore_ ||
        now < linuxDesktopStopRetryNotBefore_) return;
    // The durable desktop record fences replay even after Quit. An ordinary
    // authenticated native Stop settles it without privileged network restore.
    const auto deadline = now + agent::LinuxExplicitStopNativeBudget;
    ownerReleaseInFlight_ = true;
    desktopOwnerStopStatusInFlight_ = true;
    dispatchBoundedAgentWork<ServiceStopOutcome>(this, serviceOwnerStopWork(false, deadline), deadline,
        [this, request](ServiceStopOutcome outcome) {
            desktopOwnerStopStatusInFlight_ = false;
            ownerReleaseInFlight_ = false;
            if (request != requestGeneration_ || !desktopOwnerStopPending_) return;
            linuxDesktopStopRetryNotBefore_ = std::chrono::steady_clock::now() + 3s;
            const bool successor = outcome.linuxSuccessorSessionObserved;
            if (completeServiceStopConfirmation(std::move(outcome))) {
                updateConfiguredProfile();
                updateHealthPolling();
                if (successor) QTimer::singleShot(0, this, &ClientOrchestrator::refreshServiceSession);
            } else {
                handleUnconfirmedServiceStop();
            }
        });
#else
    struct PendingStopObservation {
        agent::ProtectionSnapshot snapshot;
        // Only the ordinary lane reports what the network does now.
        bool proven{false};
    };
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    desktopOwnerStopStatusInFlight_ = true;
    dispatchBoundedAgentWork<PendingStopObservation>(this, [factory, deadline] {
        // Return before the caller gives up on this work and its answers.
        const diagnostics::RequestDeadlineScope scope(deadline - DesktopOwnerStopReplyMargin);
        PendingStopObservation observation;
        try {
            if (auto client = factory()) {
                // A slow service still answers its owner lane, which knows
                // whether the Stop arrived.
                observation.snapshot = client->protectionStatusForOwnerRelease();
                auto proof = client->protectionStatus();
                if (proof.available) observation = {.snapshot = std::move(proof), .proven = true};
            }
        } catch (...) { }
        return observation;
    }, deadline, [this, request](const PendingStopObservation observation) {
        const auto& snapshot = observation.snapshot;
        desktopOwnerStopStatusInFlight_ = false;
        if (request != requestGeneration_ || !desktopOwnerStopPending_ || stopping() ||
            !snapshot.available || !agent::validProtectionSnapshot(snapshot)) return;

        // A lost Release reply can still have reached the service. The
        // watermark transfers cleanup ownership. Only a settled status can
        // prove that the old routes and DNS no longer carry traffic.
        const bool currentOwnerStop = snapshot.lastOwnerStop == snapshot.generation;
        if (currentOwnerStop || desktopOwnerStopAcknowledged_) {
            if (!serviceStopCleanupPending()) setDesktopOwnerStopPending(true, false, true);
            if (!observation.proven) return;
            const bool cleanupSettled = snapshot.error == agent::protection::ProtectionError::None &&
                snapshot.ownerStopCleanup == agent::OwnerStopCleanup::None;
            const bool observedOpen = snapshot.observed == agent::ProtectionObservation::Open ||
                snapshot.observed == agent::ProtectionObservation::Absent;
            // A NoBlocking preference does not prove that outstanding
            // native cleanup left internet traffic open.
            if (!internetReleaseProven(snapshot) || (!cleanupSettled && !observedOpen)) return;
            if (cleanupSettled && !currentOwnerStop) {
                // A restart can lose a provisional receipt while reporting
                // open internet. Reissue Stop through the authenticated lane.
                setDesktopOwnerStopPending(true);
                desktopOwnerStopNeedsDispatch_ = true;
                setHomeActionError(QStringLiteral("service_stop_unconfirmed"));
                publishConnectionChange();
                return;
            }
            if (cleanupSettled &&
                !agentCallInFlight() && !emittingFromCore_ && adoptServiceReleaseSnapshot(snapshot)) {
                finishServiceStop();
                updateConfiguredProfile();
                updateHealthPolling();
            } else if (!serviceStopCleanupPending() || desktopOwnerStopCleanup_ != snapshot.ownerStopCleanup) {
                desktopOwnerStopCleanup_ = snapshot.ownerStopCleanup;
                acceptPendingDesktopOwnerStop();
            }
            return;
        }
        // Preserve a Stop clicked while the service was unavailable. The
        // first authenticated observation dispatches it once.
        if (std::exchange(desktopOwnerStopNeedsDispatch_, false)) performStop();
    });
#endif
}

void ClientOrchestrator::quitDevour()
{
    if (stopping() && desktopOwnerStopPending_) return;
    // At sign-in an existing service-owned request can precede the GUI's
    // first authenticated observation. Quit must still ask the owner lane.
    if (connectionRequested_ || desktopConnectionIntentToRestore_ || canDisconnect() ||
        (ProtectionAuthorityRequiredForAdoption && desktopConnectionIntentEnabled_ && sessionControlClientFactory_)) stop();
    else clearDesktopConnectionIntent();
}

void ClientOrchestrator::startServiceSessionDiscovery()
{
    if (!sessionControlClientFactory_ || serviceDiscoveryTimer_.isActive()) return;
    // Discovery is background work: its Capabilities/SessionStatus pair must
    // not contend with cached-profile staging on the service's serial pipe.
    // Failed bootstrap also starts discovery, so recovery remains available.
    serviceDiscoveryTimer_.start();
    updateLocalPolling();
    QTimer::singleShot(0, this, &ClientOrchestrator::refreshServiceSession);
}

void ClientOrchestrator::cancelPendingServiceConnect()
{
    if (cancellationInFlight_ || !agentCallInFlight()) return;
    const auto retainedAgent = configuredAgent_;
    auto* control = dynamic_cast<agent::ILocalAgentSessionControl*>(retainedAgent.get());
    if (!control) return;
    cancellationInFlight_ = true;
    (void)runRuntimeControlNative("cancel_connect", true, [&] {
        runAgentCancellation([retainedAgent] {
            dynamic_cast<agent::ILocalAgentSessionControl*>(retainedAgent.get())->cancelPendingConnect();
        });
        return true;
    });
    cancellationInFlight_ = false;
}

ClientOrchestrator::ServiceStopOutcome ClientOrchestrator::requestServiceOwnerStop([[maybe_unused]] bool explicitRecoveryRetry)
{
    if (pendingServiceStop_) return *pendingServiceStop_;
    if (!sessionControlClientFactory_ || ownerReleaseInFlight_) return {};
    ownerReleaseInFlight_ = true;
    const auto context = clientLifecycle_->subscriptionGeneration();
    const auto deadline = ownerStopDeadline_;
    const bool desktopStop = ProtectionAuthorityRequiredForAdoption && desktopConnectionIntentEnabled_ && !deadline;
    const auto waitDeadline = desktopStop
        ? std::optional(std::chrono::steady_clock::now() + DesktopOwnerStopExchangeBudget) : deadline;
    const auto outcome = runRuntimeOwnerStop(serviceOwnerStopWork(explicitRecoveryRetry, waitDeadline), waitDeadline);
    ownerReleaseInFlight_ = false;
    if (context != clientLifecycle_->subscriptionGeneration()) return {};
    rememberServiceOwnerStopOutcome(outcome, context);
    return outcome;
}

std::function<ClientOrchestrator::ServiceStopOutcome()> ClientOrchestrator::serviceOwnerStopWork(
    [[maybe_unused]] bool explicitRecoveryRetry,
    const std::optional<std::chrono::steady_clock::time_point> waitDeadline)
{
    const auto factory = sessionControlClientFactory_;
    const auto deadline = ownerStopDeadline_;
    const bool desktopStop = ProtectionAuthorityRequiredForAdoption && desktopConnectionIntentEnabled_ && !deadline;
#if defined(__linux__) && !defined(__ANDROID__)
    const bool explicitStop = std::exchange(linuxExplicitStopPending_, false);
    bool cliStopConfirmed = false;
    if (linuxExternalStopObserved_) {
        const auto settings = desktopConnectionIntentSettingsFile_.isEmpty() ? std::make_unique<QSettings>()
            : std::make_unique<QSettings>(desktopConnectionIntentSettingsFile_, QSettings::IniFormat);
        settings->sync();
        cliStopConfirmed = settings->value(QString::fromLatin1(LinuxDesktopConfirmedStopSerialKey)).toString() ==
            linuxDesktopStopSerial_;
    }
#endif
    return [factory, deadline, desktopStop, waitDeadline
#if defined(__linux__) && !defined(__ANDROID__)
        , explicitRecoveryRetry, explicitStop, cliStopConfirmed
#endif
    ]() -> ServiceStopOutcome {
        ServiceStopOutcome result;
        std::optional<diagnostics::RequestDeadlineScope> transportDeadline;
        if (desktopStop) transportDeadline.emplace(*waitDeadline);
#if defined(__linux__) && !defined(__ANDROID__)
        struct RestoreDeadline {
            agent::LinuxAgentClock::time_point previous;
            ~RestoreDeadline() { agent::linuxOwnerReleaseDeadline = previous; }
        } restore{agent::linuxOwnerReleaseDeadline};
        if (waitDeadline)
            agent::linuxOwnerReleaseDeadline = (std::min)(restore.previous, *waitDeadline);
#endif
        try {
            auto client = factory();
            if (!client) return result;
            const auto suffix = QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
            const auto clean = [](const agent::LocalAgentSessionResult& value) {
                return value.succeeded() && value.adapterErrorCode.empty() &&
                    value.state == agent::LocalAgentConnectionState::Disconnected && !value.selection;
            };
#if defined(__linux__) && !defined(__ANDROID__)
            if (cliStopConfirmed) {
                result.stage = 3U;
                result.session = client->sessionStatus();
                result.linuxSuccessorSessionObserved = result.session.succeeded() &&
                    result.session.state == agent::LocalAgentConnectionState::Connected && result.session.selection.has_value();
                // A formerly confirmed Stop has no authority over a later session.
                result.confirmed = clean(result.session) || result.linuxSuccessorSessionObserved;
                return result;
            }
#endif
            if (deadline) {
                // The Linux service has no typed protection machine. Confirm
                // the acknowledged teardown on its own command lane without
                // waiting for an unacknowledged Connect or health reply.
                result.stage = 3U;
                result.confirmed = agent::confirmLinuxOwnerRelease(*client, suffix, *deadline);
                return result;
            }
#if defined(__linux__) && !defined(__ANDROID__)
            auto* const linuxClient = explicitStop && !waitDeadline
                ? dynamic_cast<agent::LinuxSystemBusAgentClient*>(client.get()) : nullptr;
            if (linuxClient) {
                auto stopped = linuxClient->stopAndRestoreNetwork(suffix);
                result.stage = stopped.stage;
                result.session = std::move(stopped.session);
                result.confirmed = stopped.confirmed;
                result.linuxRestore = std::move(stopped.restore);
                return result;
            }
#endif
            // Every explicit Stop starts on the independent protection lane,
            // including when a lost reply has ended the local serial call.
            result.stage = 4U;
            auto protection = client->protectionStatusForOwnerRelease();
            if (protection.available) {
                for (unsigned attempt = 0U; attempt < 3U; ++attempt) {
                    if (!agent::validProtectionSnapshot(protection)) return result;
                    result.stage = 2U;
                    auto released = client->mutateProtection(agent::ProtectionOperation::Release,
                        {.expected = protection.generation},
                        "release-owned-protection:" + suffix + ":" + std::to_string(attempt));
                    using Error = agent::protection::ProtectionError;
                    if (released.error == Error::StaleGeneration || released.error == Error::MachineBusy) {
                        result.protectionError = released.error;
                        if (attempt == 2U) return result;
                        std::this_thread::sleep_for(250ms);
                        protection = client->protectionStatusForOwnerRelease();
                        if (!protection.available) return result;
                        continue;
                    }
                    const auto matchesScope = [&](const agent::ProtectionSnapshot& snapshot) {
                        return snapshot.available && agent::validProtectionSnapshot(snapshot) &&
                            snapshot.mode == protection.mode &&
                            snapshot.generation.machineSessionId == protection.generation.machineSessionId &&
                            snapshot.generation.value >= protection.generation.value;
                    };
                    const auto currentOwnerStop = [&](const agent::ProtectionSnapshot& snapshot) {
                        return matchesScope(snapshot) && snapshot.lastOwnerStop == snapshot.generation;
                    };
                    const bool cleanupInProgress = released.error == Error::DurableWriteRequired && matchesScope(released);
                    bool openingUnproven = false;
                    if (desktopStop && waitDeadline && (cleanupInProgress || !released.available)) {
                        // The legacy mutation reply omits the owner watermark.
                        // Status proves the exact Stop while the GUI remains
                        // Stopping. The service has already begun opening traffic.
                        const auto expected = cleanupInProgress ? std::optional(released.generation) : std::nullopt;
                        const auto accepted = [&](const agent::ProtectionSnapshot& snapshot) {
                            return currentOwnerStop(snapshot) && (expected
                                ? snapshot.generation == *expected
                                : newerObservedOwnerStop(snapshot, protection.generation));
                        };
                        const auto retrying = [](const agent::ProtectionSnapshot& snapshot) {
                            return snapshot.error != Error::None &&
                                snapshot.ownerStopCleanup == agent::OwnerStopCleanup::Retrying;
                        };
                        // Return before the caller gives up on this work: an
                        // accepted Stop must not be lost with a late answer.
                        const auto replyDeadline = *waitDeadline - DesktopOwnerStopReplyMargin;
                        const diagnostics::RequestDeadlineScope replyScope(replyDeadline);
                        do {
                            // The owner lane answers while a slow service still
                            // works on ordinary requests. It shows an accepted
                            // Stop, never the opened network: that last proof
                            // comes from the ordinary lane once cleanup ends.
                            auto observed = client->protectionStatusForOwnerRelease();
                            if (accepted(observed)) {
                                released = observed;
                                openingUnproven = true;
                            }
                            if (!accepted(observed) || !retrying(observed)) {
                                // One blocked request must not take the time
                                // the owner lane needs.
                                const diagnostics::RequestDeadlineScope proofScope(
                                    std::chrono::steady_clock::now() + 2s);
                                observed = client->protectionStatus();
                                if (accepted(observed) && !(retrying(observed) &&
                                    observed.error == Error::DurableWriteRequired)) {
                                    released = std::move(observed);
                                    openingUnproven = false;
                                    break;
                                }
                            }
                            if (!accepted(observed) && matchesScope(observed) && expected &&
                                observed.generation.value > expected->value) break;
                            std::this_thread::sleep_until((std::min)(replyDeadline,
                                std::chrono::steady_clock::now() + 100ms));
                        } while (std::chrono::steady_clock::now() + 100ms < replyDeadline);
                    }
                    result.protectionError = released.error;
                    const bool ownerStop = desktopStop && currentOwnerStop(released);
                    result.cleanupAccepted = ownerStop && (openingUnproven || released.error == Error::CleanupRequired ||
                        released.error == Error::DurableWriteRequired || released.error == Error::RecoveryRequired);
                    result.confirmed = !openingUnproven && released.mode == protection.mode && internetReleaseProven(released) &&
                        (!desktopStop || released.error == Error::None);
                    if (result.confirmed) {
                        result.releasedProtection = released;
                        result.session = {};
                    }
                    return result;
                }
                return result;
            }
            result.protectionError = protection.error;
            // Only an authenticated, explicit capability refusal identifies
            // an old service. An absent reply must keep using this lane.
            if (!client->ownerReleaseStatusCapabilityRefused()) return result;
            const auto retryBusy = [&](auto&& operation) {
                agent::LocalAgentSessionResult value;
                for (unsigned attempt = 0U; attempt < 3U; ++attempt) {
                    value = operation();
                    if (value.adapterErrorCode != "machine_busy" &&
                        value.adapterErrorCode != "protection_machine_busy") break;
                    if (attempt < 2U) std::this_thread::sleep_for(250ms);
                }
                return value;
            };
            result.stage = 1U;
            std::string_view disconnectPrefix = "disconnect-session:";
#if defined(__linux__) && !defined(__ANDROID__)
            if (explicitRecoveryRetry) disconnectPrefix = agent::LinuxExplicitRecoveryDisconnectKeyPrefix;
#endif
            result.session = retryBusy([&] { return client->disconnectSession(std::string(disconnectPrefix) + suffix); });
#if defined(__linux__) && !defined(__ANDROID__)
            if (result.session.adapterErrorCode == agent::LinuxStartupRecoveryFailedCode) return result;
#endif
            result.stage = 2U;
            result.session = retryBusy([&] { return client->releaseProtection("release-protection:" + suffix); });
            if (!clean(result.session)) return result;
            result.stage = 3U;
            result.session = client->sessionStatus();
            result.confirmed = clean(result.session);
        } catch (...) { }
        return result;
    };
}

void ClientOrchestrator::rememberServiceOwnerStopOutcome(const ServiceStopOutcome& outcome, const quint64 context)
{
#if defined(__linux__) && !defined(__ANDROID__)
    if (outcome.linuxRestore) {
        linuxNetworkRestoreResult_ = outcome.linuxRestore;
        pendingServiceStop_ = outcome;
    }
#endif
    if (!outcome.confirmed) return;
    // This worker never touches the agent/core being used by the older call.
    // Its receipt fences the service immediately; local handle retirement is
    // adopted only after that call has left its critical section.
    pendingServiceStop_ = outcome;
    if (outcome.releasedProtection && protectionController_) {
        auto projection = *outcome.releasedProtection;
        projection.error = agent::protection::ProtectionError::None;
        (void)protectionController_->adoptExplicitOwnerRelease(projection, context);
    }
}

bool ClientOrchestrator::adoptServiceReleaseSnapshot(const agent::ProtectionSnapshot& snapshot)
{
    if (!internetReleaseProven(snapshot)) return false;
    // This copy retires only GUI handles and protection presentation. The
    // authenticated service still owns and reports its cleanup/journal debt.
    // Keep the actual failure in diagnostics; it cannot turn Open into BLOCK.
    if (snapshot.error != agent::protection::ProtectionError::None)
        diagnostics::record(diagnostics::Event::ConnectionCommand, {
            {diagnostics::Field::Command, 2U},
            {diagnostics::Field::Operation, static_cast<std::uint64_t>(agent::ProtectionOperation::Release)},
            {diagnostics::Field::Success, true},
            {diagnostics::Field::ProtectionError, static_cast<std::uint64_t>(snapshot.error)},
        });
    auto localReceipt = snapshot;
    localReceipt.error = agent::protection::ProtectionError::None;
    bool adopted = true;
    if (configuredAgent_) {
        auto* control = dynamic_cast<agent::ILocalAgentSessionControl*>(configuredAgent_.get());
        adopted = control && control->adoptExplicitOwnerRelease(localReceipt);
    }
    if (protectionController_)
        (void)protectionController_->adoptExplicitOwnerRelease(localReceipt,
            clientLifecycle_->subscriptionGeneration());
    if (!adopted) return false;
    const bool alreadyClean = state() == failover::ConnectionState::Disconnected &&
        !core_->canDisconnect() && !core_->automaticRecoveryPending() &&
        core_->protectionState() == failover::ProtectionState::Unprotected;
    return core_->adoptServiceOwnedCleanup(false, false) || (!configuredAgent_ && alreadyClean);
}

bool ClientOrchestrator::reconcileObservedServiceRelease(const agent::ProtectionSnapshot& snapshot, const bool fromCore)
{
    // Only the durable owner-Stop watermark revokes an older Start. Startup
    // crash recovery also releases a newer same-machine generation to IdleOpen
    // before restoring its session. A successful pipe retry can expose that
    // release while we are still Online and have never seen an IPC failure.
    // The watermark works offline and after another client starts a session.
    const bool ownerStopped = agent::validProtectionSnapshot(snapshot) && snapshot.lastOwnerStop &&
        ((connectionAuthority_ && newerObservedOwnerStop(snapshot, *connectionAuthority_)) ||
         (poolConnectRequested_ && !connectionAuthority_));
    if (ownerStopped && runtimeIntent_) (void)revokeRuntimeIntent(client_runtime::RuntimeOperationKind::ExternalOwnerStop);
    if ((!connectionRequested_ && !poolConnectRequested_ && !protectedReconnectPending_) ||
        pendingCommand_ != PendingCommand::None || agentCallInFlight() || (emittingFromCore_ && !fromCore) ||
        reconnectTeardownInProgress_) return false;
    if (!ownerStopped) {
        if (connectionRequested_ && !protectedReconnectPending_ && !serviceProtectionTransition_ &&
            !serviceRecoveryPending() && (online() || serviceProtectionSuspended_) && initialProtectionRequestBaseline_ &&
            newerObservedServiceOpening(snapshot, *initialProtectionRequestBaseline_)) {
            // This is a recovery hint, not revocation. IPC can already work
            // while native restoration still has no session/health sample.
            // Reuse discovery and the bridge's existing bounded health grace;
            // repeated status reads never renew that wait or grant a Start.
            beginServiceRecovery();
            serviceSessionPresent_ = true;
            serviceConnectionActive_ = false;
            serviceProtectionSuspended_ = false;
            updateHealthPolling();
            QTimer::singleShot(0, this, &ClientOrchestrator::refreshServiceSession);
        }
        return false;
    }
    // An accepted owner Stop ends intent even while the service reports
    // cleanup/durable-write debt. Retire only local handles; keep the original
    // debt in the service/status projection. Unlike explicit typed Release,
    // this observation cannot retire an ambiguous GUI mutation: the bridge
    // refuses those unresolved receipts.
    if (!core_->adoptServiceOwnedCleanup(false, false)) {
        // Preserve ambiguous receipts for explicit cleanup, while refusing
        // further automatic attempts under an already invalidated authority.
        core_->retireAutomaticRecovery();
    }
    invalidateReleaseObservation();
    initialProtectionRequestBaseline_.reset();
    serviceRecoveryRequest_.reset();
    connectionAuthority_.reset();
    protectedReconnectPending_ = false;
    protectedReconnectEpoch_.reset();
    pendingProtectedReconnectRequest_.reset();
    connectionRequested_ = false;
    poolConnectRequested_ = false;
    clearDesktopConnectionIntent();
    ++requestGeneration_;
    ++splitTunnelUpdateGeneration_;
    splitTunnelRestartPending_ = false;
    splitTunnelStopStarted_ = false;
    splitTunnelUpdateTimer_.stop();
    splitTunnelRestartDeadline_.reset();
    serviceSessionPresent_ = false;
    serviceReconnectPending_ = false;
    serviceConnectionActive_ = false;
    serviceSessionUnadopted_ = false;
    serviceProtectionSuspended_ = false;
    serviceProtectionTransition_ = false;
    servicePauseCacheAdopted_ = false;
    serviceStopProtectionRetained_ = false;
    homeConnectionActionPending_ = false;
    clientLifecycle_->setConnectionProofPending(false);
    updateHealthPolling();
    publishConnectionChange();
    return true;
}

bool ClientOrchestrator::reconcileServiceReleaseBeforeRecovery(const bool fromCore)
{
    if (serviceReconnectPending_) return true;
    if ((!connectionRequested_ && !poolConnectRequested_ && !protectedReconnectPending_) || !sessionControlClientFactory_ || releaseReconciliationInProgress_ ||
        (!initialProtectionRequestBaseline_ && !connectionAuthority_) ||
        pendingCommand_ != PendingCommand::None || agentCallInFlight() || reconnectTeardownInProgress_ ||
        (emittingFromCore_ && !fromCore) || (serviceProtectionSuspended_ && !fromCore)) return false;
    releaseReconciliationInProgress_ = true;
    struct Finish { bool& flag; ~Finish() { flag = false; } } finish{releaseReconciliationInProgress_};
    const auto context = clientLifecycle_->subscriptionGeneration();
    const auto request = requestGeneration_;
    const auto* target = core_.get();
    const auto coreEpoch = diagnosticsCoreEpoch_;
    const auto factory = sessionControlClientFactory_;
    const auto snapshot = runAgentCall([factory] {
        const diagnostics::RequestPurposeScope purpose(diagnostics::RecoveryRequestPurpose);
        const diagnostics::RequestDeadlineScope deadline(diagnostics::SpanClock::now() + 2s);
        try { if (auto client = factory()) return client->protectionStatus(); } catch (...) { }
        return agent::ProtectionSnapshot{};
    });
    // A new request or binding supersedes this decision. A split-policy
    // notification alone keeps its authority and the next Prepare reads the
    // updated immutable policy.
    if (context != clientLifecycle_->subscriptionGeneration() || request != requestGeneration_ ||
        core_.get() != target || coreEpoch != diagnosticsCoreEpoch_ ||
        pendingCommand_ != PendingCommand::None || (!connectionRequested_ && !poolConnectRequested_)) return true;
    return reconcileObservedServiceRelease(snapshot, fromCore);
}

bool ClientOrchestrator::acceptNormalReconnectRelease(const agent::ProtectionSnapshot& snapshot)
{
    if ((!protectedReconnectPending_ && !connectionRequested_) || !internetReleaseProven(snapshot) ||
        (snapshot.mode != agent::protection::ProtectionMode::Normal && !snapshot.normalRequestReleased) ||
        snapshot.phase != agent::protection::ProtectionPhase::IdleOpen ||
        (snapshot.observed != agent::ProtectionObservation::Open &&
         snapshot.observed != agent::ProtectionObservation::Absent)) return false;
    // The service owns the single protection deadline. Its release receipt
    // retires the expired epoch while the original user intent stays active.
    protectedReconnectPending_ = false;
    protectedReconnectEpoch_.reset();
    pendingProtectedReconnectRequest_.reset();
    initialProtectionRequestBaseline_ = snapshot.generation;
    homeConnectionActionPending_ = false;
    ++requestGeneration_;
    ++splitTunnelUpdateGeneration_;
    splitTunnelRestartPending_ = false;
    splitTunnelUpdateTimer_.stop();
    pendingNormalReconnectRelease_ = snapshot;
    serviceProtectionSuspended_ = true;
    serviceProtectionTransition_ = true;
    serviceStopProtectionRetained_ = false;
    healthTimer_.stop();
    auto projection = snapshot;
    projection.error = agent::protection::ProtectionError::None;
    if (protectionController_)
        (void)protectionController_->adoptExplicitOwnerRelease(projection,
            clientLifecycle_->subscriptionGeneration());
    settleNormalReconnectRelease();
    if (pendingNormalReconnectRelease_) emit connectionChanged();
    return true;
}

void ClientOrchestrator::invalidateReleaseObservation()
{
    releaseObservationTimer_.stop();
    if (releaseObservation_) {
        releaseObservation_->canceled.store(true, std::memory_order_release);
        if (!releaseObservation_->finished.load(std::memory_order_acquire))
            retiredReleaseObservations_.push_back(releaseObservation_);
    }
    releaseObservation_.reset();
}

void ClientOrchestrator::drainReleaseObservations()
{
    invalidateReleaseObservation();
    // Factories may borrow their owner. Only shutdown waits for already
    // running bounded IPC; Stop/reset merely cancel publication and continue.
    for (const auto& state : retiredReleaseObservations_)
        state->finished.wait(false, std::memory_order_acquire);
    retiredReleaseObservations_.clear();
}

void ClientOrchestrator::queueReleaseObservation(const bool reconnect)
{
    std::erase_if(retiredReleaseObservations_, [](const auto& state) {
        return state->finished.load(std::memory_order_acquire);
    });
    // Keep one outstanding read per controller even when Stop/new Start has
    // invalidated its result. Repeated request changes cannot build a backlog.
    if (!retiredReleaseObservations_.empty()) return;
    if (releaseObservation_ || reconnectStatusInFlight_ || backgroundWorkSuspended_ ||
        !sessionControlClientFactory_ || (!reconnect && (!connectionRequested_ ||
        protectedReconnectPending_ || !initialProtectionRequestBaseline_)) ||
        (reconnect && (!protectedReconnectPending_ || !protectedReconnectEpoch_))) return;
    auto state = std::make_shared<ReleaseObservationState>();
    state->reconnect = reconnect;
    state->context = clientLifecycle_->subscriptionGeneration();
    state->request = requestGeneration_;
    state->splitGeneration = splitTunnelUpdateGeneration_;
    state->coreEpoch = diagnosticsCoreEpoch_;
    state->expected = reconnect ? *protectedReconnectEpoch_ : *initialProtectionRequestBaseline_;
    state->observed = state->expected;
    state->trace = diagnostics::currentRequestTrace;
    const auto factory = sessionControlClientFactory_;
    const auto pending = reconnect ? pendingProtectedReconnectRequest_ : std::nullopt;
    releaseObservation_ = state;
    const auto record = [state](const std::uint64_t stage) {
        diagnostics::record(diagnostics::Event::ConnectPhase, {
            {diagnostics::Field::Operation, 785U}, {diagnostics::Field::NativeSubstep, stage},
            {diagnostics::Field::Epoch, state->request},
            {diagnostics::Field::RoleGeneration, state->splitGeneration},
            {diagnostics::Field::RequestCorrelation, state->trace.correlation},
            {diagnostics::Field::RequestCorrelationHigh, state->trace.correlationHigh},
            {diagnostics::Field::DurationMicroseconds, diagnostics::spanMicroseconds(
                diagnostics::SpanClock::now() - state->dispatched)},
        });
    };
    record(1U);
    detail::responsiveWorkers().observation.enqueue(std::packaged_task<void()>([state, factory, pending, record] {
        struct Finish {
            const std::shared_ptr<ReleaseObservationState>& state;
            ~Finish() {
                state->finished.store(true, std::memory_order_release);
                state->finished.notify_all();
            }
        } finish{state};
        const diagnostics::RequestTraceScope scope(state->trace);
        record(2U);
        if (state->canceled.load(std::memory_order_acquire)) { record(3U); return; }
        try {
            if (auto client = factory()) {
                if (state->reconnect) {
                    // Replay the original immutable command-39 body to learn
                    // its own same-owner reattach epoch, never a guessed one.
                    if (pending) {
                        const auto replay = client->mutateProtection(agent::ProtectionOperation::DisconnectProtected,
                            pending->mutation, pending->idempotencyKey);
                        if (replay.available && agent::validProtectionSnapshot(replay) && replay.reconnectEpoch &&
                            replay.reconnectEpoch->machineSessionId == pending->mutation.expected.machineSessionId &&
                            replay.reconnectEpoch->value > pending->mutation.expected.value)
                            state->observed = *replay.reconnectEpoch;
                    }
                    if (!state->canceled.load(std::memory_order_acquire)) {
                        state->snapshot = client->protectionStatusForReconnect(state->observed);
                        const auto current = state->snapshot.generation;
                        if (!state->canceled.load(std::memory_order_acquire) && state->snapshot.available &&
                            state->snapshot.error == agent::protection::ProtectionError::StaleGeneration &&
                            current.machineSessionId == state->observed.machineSessionId &&
                            current.value > state->observed.value) {
                            // An automatic service teardown can advance the
                            // retained epoch. Its current generation can prove
                            // terminal release, but grants no reconnect epoch.
                            auto terminal = client->protectionStatusForReconnect(current);
                            if (terminal.generation == current && terminal.normalRequestReleased &&
                                internetReleaseProven(terminal)) {
                                state->observed = current;
                                state->snapshot = std::move(terminal);
                            }
                        }
                    }
                } else {
                    const auto discovery = client->protectionStatusForOwnerRelease();
                    if (!state->canceled.load(std::memory_order_acquire) &&
                        discovery.available && agent::validProtectionSnapshot(discovery)) {
                        const auto terminal = client->protectionStatusForReconnect(discovery.generation);
                        if (terminal.generation == discovery.generation) state->snapshot = terminal;
                    }
                }
            }
        } catch (...) { }
        record(3U);
    }));
    releaseObservationTimer_.start();
}

void ClientOrchestrator::consumeReleaseObservation()
{
    const auto state = releaseObservation_;
    if (!state || !state->finished.load(std::memory_order_acquire)) return;
    invalidateReleaseObservation();
    diagnostics::record(diagnostics::Event::ConnectPhase, {
        {diagnostics::Field::Operation, 785U}, {diagnostics::Field::NativeSubstep, 4U},
        {diagnostics::Field::Epoch, state->request},
        {diagnostics::Field::RoleGeneration, state->splitGeneration},
        {diagnostics::Field::RequestCorrelation, state->trace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, state->trace.correlationHigh},
        {diagnostics::Field::DurationMicroseconds, diagnostics::spanMicroseconds(
            diagnostics::SpanClock::now() - state->dispatched)},
    });
    if (backgroundWorkSuspended_ || state->coreEpoch != diagnosticsCoreEpoch_ ||
        state->context != clientLifecycle_->subscriptionGeneration() ||
        state->request != requestGeneration_ || state->splitGeneration != splitTunnelUpdateGeneration_ ||
        pendingCommand_ == PendingCommand::Stop) return;
    if (state->reconnect) {
        if (state->observed != state->expected &&
            newerObservedOwnerStop(state->snapshot, connectionAuthority_.value_or(state->expected))) {
            (void)reconcileObservedServiceRelease(state->snapshot);
            return;
        }
        (void)applyReconnectObservation(state->snapshot, state->observed, state->expected,
            state->context, state->request, state->splitGeneration, nullptr);
        return;
    }
    // Initial-request and retained-reconnect observations each carry their
    // own authenticated generation. An older receipt cannot retire a newer epoch.
    if (!connectionRequested_ || protectedReconnectPending_ || !initialProtectionRequestBaseline_ ||
        *initialProtectionRequestBaseline_ != state->expected) return;
    // Owner discovery only nominates the exact generation independently read above.
    if (state->snapshot.generation.machineSessionId != state->expected.machineSessionId ||
        state->snapshot.generation.value <= state->expected.value || !state->snapshot.normalRequestReleased) return;
    (void)acceptNormalReconnectRelease(state->snapshot);
}

bool ClientOrchestrator::applyReconnectObservation(const agent::ProtectionSnapshot& snapshot,
    const agent::protection::Generation& observedEpoch, const agent::protection::Generation& epoch,
    const quint64 context, const std::uint64_t request, const std::uint64_t splitGeneration,
    bool* retainedProtectionConfirmed)
{
    if (context != clientLifecycle_->subscriptionGeneration() || request != requestGeneration_ ||
        splitGeneration != splitTunnelUpdateGeneration_ || !protectedReconnectEpoch_ || *protectedReconnectEpoch_ != epoch ||
        snapshot.generation.machineSessionId != observedEpoch.machineSessionId ||
        snapshot.generation.value < observedEpoch.value) return false;
    if (!snapshot.available || !agent::validProtectionSnapshot(snapshot)) return false;
    protectedReconnectEpoch_ = observedEpoch;
    // Opening is terminal even while the service retains journal/cleanup
    // debt. Preserve the same release proof used by explicit owner Stop.
    if (acceptNormalReconnectRelease(snapshot)) return true;
    if (snapshot.error != agent::protection::ProtectionError::None) return false;
    // Mode is part of the authenticated epoch observation. A completed
    // Normal -> Strict/NoBlocking choice must change the attempt gate too.
    protectedReconnectMode_ = snapshot.mode;
    using namespace agent::protection;
    const bool retained = snapshot.mode == ProtectionMode::NoBlocking
        ? snapshot.phase == ProtectionPhase::IdleOpen || snapshot.phase == ProtectionPhase::ConnectingProtected
        : snapshot.observed == agent::ProtectionObservation::Protected &&
            (snapshot.phase == ProtectionPhase::DisconnectedProtected || snapshot.phase == ProtectionPhase::ConnectingProtected);
    if (retainedProtectionConfirmed) *retainedProtectionConfirmed = retained;
    if (pendingProtectedReconnectRequest_ && retained && !agentCallInFlight() && !emittingFromCore_) {
        const bool protectedState = snapshot.mode != ProtectionMode::NoBlocking;
        auto* control = configuredAgent_ ? dynamic_cast<agent::ILocalAgentSessionControl*>(configuredAgent_.get()) : nullptr;
        if ((!configuredAgent_ || (control && control->adoptProtectedDisconnect(snapshot))) &&
            core_->adoptProtectedDisconnect(protectedState)) {
            pendingProtectedReconnectRequest_.reset();
            serviceSessionPresent_ = false;
            serviceConnectionActive_ = false;
            serviceSessionUnadopted_ = false;
            serviceStopProtectionRetained_ = protectedState;
            serviceProtectionSuspended_ = false;
            serviceProtectionTransition_ = false;
            routePreferenceError_.clear();
            if (auto change = std::exchange(pendingReconnectRouteChange_, {}); change && connectionRequested_) {
                const auto coreEpoch = diagnosticsCoreEpoch_;
                change();
                // A lost reply deferred both the route change and its
                // replacement attempt. Resume the latter once the exact
                // retained epoch is confirmed, as on the synchronous path.
                QTimer::singleShot(0, this, [this, context, request, splitGeneration, coreEpoch, observedEpoch] {
                    if (context == clientLifecycle_->subscriptionGeneration() && request == requestGeneration_ &&
                        splitGeneration == splitTunnelUpdateGeneration_ && coreEpoch == diagnosticsCoreEpoch_ &&
                        connectionRequested_ && protectedReconnectPending_ && protectedReconnectEpoch_ == observedEpoch &&
                        !pendingProtectedReconnectRequest_ && pendingCommand_ == PendingCommand::None &&
                        !stopping() && !core_->activeCandidate() && !core_->automaticRecoveryPending())
                        startConnection(false);
                });
            }
            updateHealthPolling();
            publishConnectionChange();
        }
    }
    return false;
}

bool ClientOrchestrator::observeNormalReconnectRelease(bool* retainedProtectionConfirmed)
{
    if (retainedProtectionConfirmed) *retainedProtectionConfirmed = false;
    if (!protectedReconnectPending_ || !sessionControlClientFactory_ ||
        !protectedReconnectEpoch_ || reconnectStatusInFlight_) return false;
    if (!retainedProtectionConfirmed) {
        queueReleaseObservation(true);
        return false;
    }
    // The candidate gate still requires a fresh exact proof. It uses the
    // admission worker, independently of both periodic observation and Stop.
    reconnectStatusInFlight_ = true;
    const auto factory = sessionControlClientFactory_;
    const auto context = clientLifecycle_->subscriptionGeneration();
    const auto epoch = *protectedReconnectEpoch_;
    const auto request = requestGeneration_;
    const auto splitGeneration = splitTunnelUpdateGeneration_;
    const auto pending = pendingProtectedReconnectRequest_;
    struct Observation {
        agent::ProtectionSnapshot snapshot;
        agent::protection::Generation epoch;
    };
    const auto observation = runAgentAdmission([factory, epoch, pending] {
        const diagnostics::RequestPurposeScope purpose(diagnostics::RecoveryRequestPurpose);
        const diagnostics::RequestDeadlineScope deadline(diagnostics::SpanClock::now() + 2s);
        auto exactEpoch = epoch;
        try {
            if (auto client = factory()) {
                // An uncertain response may hide an automatic same-SID
                // Reattach. Replay the original key/body to discover command
                // 39's own epoch rather than guessing current generation.
                if (pending) {
                    const auto replay = client->mutateProtection(agent::ProtectionOperation::DisconnectProtected,
                        pending->mutation, pending->idempotencyKey);
                    if (replay.available && agent::validProtectionSnapshot(replay) && replay.reconnectEpoch &&
                        replay.reconnectEpoch->machineSessionId == pending->mutation.expected.machineSessionId &&
                        replay.reconnectEpoch->value > pending->mutation.expected.value)
                        exactEpoch = *replay.reconnectEpoch;
                }
                return Observation{client->protectionStatusForReconnect(exactEpoch), exactEpoch};
            }
        }
        catch (...) { }
        return Observation{{}, exactEpoch};
    });
    reconnectStatusInFlight_ = false;
    return applyReconnectObservation(observation.snapshot, observation.epoch, epoch, context,
        request, splitGeneration, retainedProtectionConfirmed);
}

bool ClientOrchestrator::observeInitialNormalRelease()
{
    if (!connectionRequested_ || protectedReconnectPending_ || !sessionControlClientFactory_ ||
        !initialProtectionRequestBaseline_ || reconnectStatusInFlight_) return false;
    queueReleaseObservation(false);
    return false;
}

bool ClientOrchestrator::captureInitialProtectionBaseline()
{
    if (!sessionControlClientFactory_) return true;
    if (reconnectStatusInFlight_) return false;
    reconnectStatusInFlight_ = true;
    struct Finish { bool& active; ~Finish() { active = false; } } finish{reconnectStatusInFlight_};
    const auto factory = sessionControlClientFactory_;
    const auto context = clientLifecycle_->subscriptionGeneration();
    const auto splitGeneration = splitTunnelUpdateGeneration_;
    // One bounded retirement followed by one fresh baseline read. A terminal
    // receipt predating this explicit Start belongs to the previous request.
    for (unsigned stage = 0U; stage < 2U; ++stage) {
        const auto request = requestGeneration_;
        const bool knownNormal = protectionController_ && protectionController_->available() &&
            protectionController_->mode() == QStringLiteral("normal");
        struct Baseline {
            agent::ProtectionSnapshot snapshot;
            bool capabilityRefused{false};
            bool terminalRequestReleased{false};
        };
        const auto result = runAgentAdmission([factory, knownNormal] {
            Baseline result;
            try {
                if (auto client = factory()) {
                    const unsigned attempts = knownNormal ? 3U : 1U;
                    for (unsigned attempt = 0U; attempt < attempts; ++attempt) {
                        // This path is entered only by a new explicit Start.
                        // An admitted future owner can obtain a private grant
                        // after the service proves a clean owner handoff.
                        result.snapshot = client->protectionStatusForExplicitStart();
                        result.capabilityRefused = client->ownerReleaseStatusCapabilityRefused();
                        if (result.capabilityRefused || (agent::validProtectionSnapshot(result.snapshot) &&
                            (result.snapshot.available || result.snapshot.explicitStartAuthority))) break;
                    }
                    if (result.snapshot.available && agent::validProtectionSnapshot(result.snapshot)) {
                        const auto terminal = client->protectionStatusForReconnect(result.snapshot.generation);
                        result.terminalRequestReleased = terminal.generation == result.snapshot.generation &&
                            terminal.normalRequestReleased && internetReleaseProven(terminal);
                    }
                }
            } catch (...) { }
            return result;
        });
        if (context != clientLifecycle_->subscriptionGeneration() || request != requestGeneration_ ||
            splitGeneration != splitTunnelUpdateGeneration_ || pendingCommand_ == PendingCommand::Stop) return false;
        if (result.terminalRequestReleased) {
            if (stage != 0U) {
                homeConnectionActionPending_ = false;
                setHomeActionError(QStringLiteral("service_unavailable"));
                publishConnectionChange();
                return false;
            }
            // An exact current-generation proof ends the old request even if
            // this GUI never observed its deadline. Retire its service fence
            // before creating the new request; never infer this from IdleOpen.
            protectedReconnectPending_ = false;
            protectedReconnectEpoch_.reset();
            pendingProtectedReconnectRequest_.reset();
            initialProtectionRequestBaseline_.reset();
            if (!confirmServiceStop()) { handleUnconfirmedServiceStop(); return false; }
            if (context != clientLifecycle_->subscriptionGeneration() ||
                splitGeneration != splitTunnelUpdateGeneration_ || pendingCommand_ == PendingCommand::Stop) return false;
            continue;
        }
        const bool validBaseline = agent::validProtectionSnapshot(result.snapshot);
        const bool privateStartGrant = validBaseline && result.snapshot.explicitStartAuthority.has_value();
        if (result.snapshot.available && validBaseline)
            connectionAuthority_ = result.snapshot.generation;
        else if (privateStartGrant) connectionAuthority_ = result.snapshot.explicitStartAuthority;
        else connectionAuthority_.reset();
        if (protectedReconnectPending_) return true;
        if (result.snapshot.available && validBaseline)
            initialProtectionRequestBaseline_ = result.snapshot.generation;
        else if (knownNormal && !result.capabilityRefused && !privateStartGrant) {
            // A missing current baseline cannot be replaced by an older
            // terminal receipt. The next explicit Start repeats admission.
            homeConnectionActionPending_ = false;
            setHomeActionError(QStringLiteral("service_unavailable"));
            publishConnectionChange();
            return false;
        } else initialProtectionRequestBaseline_.reset();
        return true;
    }
    return false;
}

void ClientOrchestrator::settleNormalReconnectRelease()
{
    if (!pendingNormalReconnectRelease_) return;
    if (agentCallInFlight() || emittingFromCore_) {
        QTimer::singleShot(50, this, &ClientOrchestrator::settleNormalReconnectRelease);
        return;
    }
    if (!adoptServiceReleaseSnapshot(*pendingNormalReconnectRelease_)) {
        QTimer::singleShot(250, this, &ClientOrchestrator::settleNormalReconnectRelease);
        return;
    }
    pendingNormalReconnectRelease_.reset();
    serviceStopProtectionRetained_ = false;
    serviceSessionPresent_ = false;
    serviceConnectionActive_ = false;
    serviceSessionUnadopted_ = false;
    serviceProtectionSuspended_ = false;
    serviceProtectionTransition_ = false;
    servicePauseCacheAdopted_ = false;
    serviceRecoveryRequest_.reset();
    if (auto change = std::exchange(pendingReconnectRouteChange_, {}); change && connectionRequested_)
        change();
    updateHealthPolling();
    publishConnectionChange();
}

void ClientOrchestrator::disconnectForForeignVpn()
{
    if (protectedReconnectPending_ && protectedReconnectMode_ == agent::protection::ProtectionMode::Normal) {
        // A GUI-side foreign-VPN veto never sends Connect to the service, so
        // it must explicitly terminate Normal's retained replacement lease.
        protectedReconnectPending_ = false;
        protectedReconnectEpoch_.reset();
        pendingProtectedReconnectRequest_.reset();
        ++splitTunnelUpdateGeneration_;
        splitTunnelRestartPending_ = false;
        splitTunnelUpdateTimer_.stop();
        if (sessionControlClientFactory_) {
            if (!confirmServiceStop()) handleUnconfirmedServiceStop();
        } else (void)runRuntimeConnectionWork([&] { core_->disconnect(); });
        if (refreshForeignVpnConflict() && !hasForeignVpnConflict()) setHomeActionError(QStringLiteral("other_vpn"));
    } else if (protectedReconnectPending_) (void)runRuntimeConnectionWork([&] { core_->disconnectProtected(); });
    else if (canDisconnect() || core_->automaticRecoveryPending()) {
        // A prior typed owner release may already have retired this request.
        // Repeating the foreign-VPN veto must not create a legacy disconnect
        // and release against its newer clean generation.
        (void)runRuntimeConnectionWork([&] { core_->disconnect(); });
    }
}



void ClientOrchestrator::refreshServiceSession()
{
    if (!mobileApplicationActive_) return;
    if (!sessionControlClientFactory_) return;
    if (desktopOwnerStopPending_) {
        refreshPendingDesktopOwnerStop();
        updateConnectionIntentRetry();
        return;
    }
#if defined(__linux__) && !defined(__ANDROID__)
    if (ownerReleaseInFlight_) return;
#endif
    if (agentCallInFlight() || emittingFromCore_ || pendingCommand_ == PendingCommand::Stop) {
        if (!initialServiceDiscoveryFinished_) QTimer::singleShot(50, this, [this] {
            if (!initialServiceDiscoveryFinished_) refreshServiceSession();
        });
        return;
    }
    if (online() && !serviceRecoveryPending()) {
        // A session already authenticated through this controller needs no
        // startup adoption; never leave its initial admission gate pending.
        if (!initialServiceDiscoveryFinished_) {
            initialServiceDiscoveryFinished_ = true;
            publishConnectionChange();
        }
        return;
    }
    struct Discovery {
        agent::LocalAgentCapabilities capabilities;
        agent::LocalAgentSessionResult session;
        agent::ProtectionSnapshot protection;
        bool authorityPrefixPending{false};
    };
    const bool recoveringService = serviceRecoveryPending();
    const bool restoringDesktopIntent = ProtectionAuthorityRequiredForAdoption && desktopConnectionIntentToRestore_.has_value();
    const bool observeDesktopProtection = desktopConnectionIntentEnabled_ && ProtectionAuthorityRequiredForAdoption;
    const auto recoveryRequest = requestGeneration_;
    const auto recoveryCoreEpoch = diagnosticsCoreEpoch_;
    const bool acquiringIntent = (!connectionRequested_ || desktopIntentNeedsAuthority_) &&
        !poolConnectRequested_ && !protectedReconnectPending_;
    const auto discovery = runAgentCall([this, recoveringService, acquiringIntent, restoringDesktopIntent, observeDesktopProtection] {
        std::optional<diagnostics::RequestDeadlineScope> recoveryDeadline;
        if (recoveringService || restoringDesktopIntent || observeDesktopProtection)
            recoveryDeadline.emplace(diagnostics::SpanClock::now() + 3s);
        try {
            if (auto* control = dynamic_cast<agent::ILocalAgentSessionControl*>(configuredAgent_.get()))
                control->retryRetiredConnectCleanup();
            auto client = sessionControlClientFactory_();
            if (client) {
#if defined(__linux__) && !defined(__ANDROID__)
                struct RestoreDeadline {
                    agent::LinuxAgentClock::time_point previous;
                    ~RestoreDeadline() { agent::linuxOwnerReleaseDeadline = previous; }
                } restore{agent::linuxOwnerReleaseDeadline};
                agent::linuxOwnerReleaseDeadline = (std::min)(restore.previous,
                    agent::LinuxAgentClock::now() + agent::LinuxOwnerReleaseExchange);
                // Read the independently published phase before a capability
                // probe can wait on the native mutation lane.
                auto session = client->sessionStatus();
                if (session.adapterErrorCode == agent::LinuxStartupRecoveryFailedCode ||
                    session.adapterErrorCode == agent::LinuxStartupRecoveryPendingCode)
                    return Discovery{.session = std::move(session)};
                auto capabilities = client->capabilities();
#else
                auto capabilities = client->capabilities();
                auto session = client->sessionStatus();
#endif
                agent::ProtectionSnapshot protection;
                if (recoveringService || restoringDesktopIntent || (observeDesktopProtection &&
                    (session.error == agent::LocalAgentError::None || session.adapterErrorCode == ServiceReconnectPendingCode)) ||
                    session.state == agent::LocalAgentConnectionState::Connected) {
                    // Keep the Connected discovery hint when this read throws
                    // too, so new-intent admission remains pending below.
                    try { protection = client->protectionStatus(); } catch (...) { }
                }
                bool authorityPrefixPending = false;
                if (acquiringIntent && session.state == agent::LocalAgentConnectionState::Connected) {
                    // SessionStatus is only a discovery hint. Its delayed
                    // Connected reply must not acquire a post-Stop generation.
                    // Use protection as a prefix for a fresh session read;
                    // idle discovery still performs its single existing read.
                    const bool validPrefix = agent::validProtectionSnapshot(protection);
                    if (validPrefix && protection.lastOwnerStop && (!protection.available ||
                        protection.generation.value <= protection.lastOwnerStop->value))
                        session = {};
                    else if (ProtectionAuthorityRequiredForAdoption && (!protection.available || !validPrefix ||
                        protection.error != agent::protection::ProtectionError::None)) {
                        // Connected alone cannot acquire an automatic intent:
                        // a lost prefix would strand it with null authority.
                        // Keep startup admission pending and let bounded
                        // discovery retry without mutating the saved session.
                        authorityPrefixPending = true;
                        session = {.error = agent::LocalAgentError::Unavailable};
                    } else if (ProtectionAuthorityRequiredForAdoption || (validPrefix && protection.available))
                        session = client->sessionStatus();
                    // Otherwise (no protection service): adopt the first
                    // Connected read, exactly as before authority binding.
                }
                return Discovery{std::move(capabilities), std::move(session), std::move(protection), authorityPrefixPending};
            }
        } catch (...) { }
        return Discovery{.session = {.error = agent::LocalAgentError::Unavailable}};
    });
    if (discovery.capabilities.available) {
        if (unavailableProtocols_ != discovery.capabilities.unavailableProtocols) {
            unavailableProtocols_ = discovery.capabilities.unavailableProtocols;
            emit routeDataChanged();
        }
    }
    // Discovery pumps GUI events. A Connected reply sampled before Stop must
    // never acquire authority or persist Connected when it finally returns.
    if (desktopConnectionIntentEnabled_ &&
        (desktopOwnerStopPending_ || requestGeneration_ != recoveryRequest)) return;
    const auto& result = discovery.session;
    using ProtectionError = agent::protection::ProtectionError;
    using ProtectionPhase = agent::protection::ProtectionPhase;
    const auto& protection = discovery.protection;
    const bool ownerProtectionAvailable = protection.available && agent::validProtectionSnapshot(protection);
    if (observeDesktopProtection && ownerProtectionAvailable && result.succeeded()) {
        startupProtectionObserved_ = true;
        if (const auto pending = std::exchange(pendingStartupConnect_, std::nullopt)) {
            QTimer::singleShot(0, this, [this, request = *pending] {
                if (request == requestGeneration_ && !desktopOwnerStopPending_ && canStart()) startOnApplicationStartup();
            });
        }
    }
    const bool currentOwnerStop = ownerProtectionAvailable && protection.lastOwnerStop == protection.generation;
    if (observeDesktopProtection && !currentOwnerStop && result.error == agent::LocalAgentError::Rejected &&
        result.sessionError == agent::LocalAgentSessionError::RecoveryRequired &&
        result.state == agent::LocalAgentConnectionState::Disconnected && !result.selection &&
        result.adapterErrorCode == ServiceReconnectPendingCode) {
        // The owner lane keeps the request even while the service opens the
        // internet between attempts. Discard a GUI replay of that request.
        if (!serviceReconnectPending_) {
            if (desktopIntentNeedsAuthority_) connectionRequested_ = false;
            clearDesktopConnectionIntent();
            pendingCommand_ = PendingCommand::None;
            pendingCommandTimer_.stop();
            pendingStartExplicit_ = false;
        }
        serviceReconnectPending_ = true;
        serviceSessionPresent_ = true;
        serviceConnectionActive_ = false;
        serviceSessionUnadopted_ = !core_->activeCandidate();
        initialServiceDiscoveryFinished_ = true;
        updateHealthPolling();
        publishConnectionChange();
        return;
    }
    if (result.succeeded() || currentOwnerStop || result.error == agent::LocalAgentError::AuthenticationRequired) {
        if (std::exchange(serviceReconnectPending_, false) && !result.succeeded()) {
            serviceSessionPresent_ = false;
            serviceSessionUnadopted_ = false;
        }
    }
    const bool serviceConnecting = observeDesktopProtection && ownerProtectionAvailable &&
        protection.phase == ProtectionPhase::ConnectingProtected && protection.error == ProtectionError::None;
    const bool serviceSignedProfileNeedsRefresh = observeDesktopProtection && ownerProtectionAvailable &&
        !currentOwnerStop && protection.phase == ProtectionPhase::IdleOpen &&
        protection.error == ProtectionError::ClockUntrusted && protection.profileExpired &&
        (protection.observed == agent::ProtectionObservation::Open || protection.observed == agent::ProtectionObservation::Absent) &&
        result.error == agent::LocalAgentError::None && result.state == agent::LocalAgentConnectionState::Disconnected &&
        !result.selection;
    if (serviceSignedProfileNeedsRefresh && desktopValidityRefreshAuthority_ != protection.generation &&
        !poolSourceActive_ && requestedPoolKey_.isEmpty() && !runtimeIntent_ &&
        (!desktopConnectionIntentToRestore_ || desktopConnectionIntentToRestore_->poolKey.isEmpty())) {
        // The authenticated service completed its fail-open cleanup and the
        // owner's request needs a newly staged lease. An explicit Stop still
        // fences this generation while enrollment retries the renewal.
        desktopValidityRefreshAuthority_ = protection.generation;
        desktopConnectionIntentToRestore_.reset();
        desktopIntentNeedsAuthority_ = false;
        serviceRecoveryRequest_.reset();
        serviceReconnectPending_ = false;
        serviceSessionPresent_ = false;
        serviceConnectionActive_ = false;
        serviceSessionUnadopted_ = false;
        connectionAuthority_ = protection.generation;
        initialProtectionRequestBaseline_ = protection.generation;
        connectionRequested_ = true;
        ++requestGeneration_;
        initialServiceDiscoveryFinished_ = true;
        setHomeActionError(QStringLiteral("profile_refresh_required"));
        if (configuredProfile_) clientLifecycle_->requestProfileRenewalAfterConnectionFailure(*configuredProfile_);
        updateConnectionIntentRetry();
        publishConnectionChange();
        return;
    }
    const bool serviceResumeProfileExpired = observeDesktopProtection && ownerProtectionAvailable &&
        protection.phase == ProtectionPhase::IdleOpen && protection.error == ProtectionError::ProfileExpired &&
        (protection.observed == agent::ProtectionObservation::Open || protection.observed == agent::ProtectionObservation::Absent) &&
        result.state == agent::LocalAgentConnectionState::Disconnected && !result.selection;
    if (serviceResumeProfileExpired) {
        clearDesktopConnectionIntent();
        setHomeActionError(QStringLiteral("startup_reconnect_profile_expired"));
    }
    if (desktopConnectionIntentToRestore_ && ownerProtectionAvailable) {
        const auto& saved = *desktopConnectionIntentToRestore_;
        const bool ownerStopped = protection.lastOwnerStop &&
            (!saved.authority || newerObservedOwnerStop(protection, *saved.authority));
        const bool changedMachine = saved.authority &&
            saved.authority->machineSessionId != protection.generation.machineSessionId;
        if (ownerStopped || changedMachine) clearDesktopConnectionIntent();
        else if (result.succeeded() && !serviceConnecting && protection.phase != ProtectionPhase::PausedOpen) {
            const bool connected = result.state == agent::LocalAgentConnectionState::Connected;
            const bool matchingProfile = configuredProfile_ &&
                configuredProfile_->profileId == saved.profileId.toStdString() &&
                configuredProfile_->deviceId == saved.deviceId.toStdString();
            const bool matchingLiveSelection = result.selection && matchingProfile &&
                result.selection->profileId == configuredProfile_->profileId &&
                result.selection->deviceId == configuredProfile_->deviceId;
            const bool poolLoaded = keyPool_ && keyPool_->available();
            const bool matchingPoolKey = !saved.poolKey.isEmpty() && poolLoaded &&
                !keyPool_->serverIdForKey(saved.poolKey).isEmpty();
            const bool canRestore = saved.poolKey.isEmpty() ? matchingProfile && (!connected || matchingLiveSelection)
                : !connected && matchingPoolKey;
            if (canRestore) {
                requestedPoolKey_ = saved.poolKey;
                connectionAuthority_ = saved.authority.value_or(protection.generation);
                initialProtectionRequestBaseline_ = protection.generation;
                desktopConnectionIntentToRestore_.reset();
                connectionRequested_ = true;
                ++requestGeneration_;
                rememberDesktopConnectionIntent();
                if (matchingLiveSelection) beginServiceRecovery();
                updateConnectionIntentRetry();
            } else if (result.state == agent::LocalAgentConnectionState::Disconnected && !result.selection &&
                (saved.poolKey.isEmpty() ? configuredProfile_.has_value() && !matchingProfile
                                       : poolLoaded && !matchingPoolKey)) {
                clearDesktopConnectionIntent();
                updateConnectionIntentRetry();
                setHomeActionError(QStringLiteral("saved_connection_unavailable"));
            }
        }
    }
#if defined(__linux__) && !defined(__ANDROID__)
    const bool restoreProven = linuxNetworkRestoreResult_ &&
        linuxNetworkRestoreResult_->status == agent::LinuxNetworkRestoreStatus::Restored;
    const bool restorationIncomplete = linuxNetworkRestoreResult_ && !restoreProven;
    const bool agentUnreachable = !discovery.capabilities.available && result.error == agent::LocalAgentError::Unavailable;
    linuxAgentRecoveryAvailable_ = restorationIncomplete ||
        result.adapterErrorCode == agent::LinuxStartupRecoveryFailedCode || (!restoreProven && agentUnreachable);
    if (protectionController_) protectionController_->setExternalRecoveryRequired(linuxAgentRecoveryAvailable_);
    if (result.adapterErrorCode == agent::LinuxStartupRecoveryFailedCode) {
        serviceRecoveryRequest_.reset();
        connectionRequested_ = false;
        core_->retireAutomaticRecovery();
        serviceSessionPresent_ = true; // Enables Stop while cleanup debt remains.
        serviceConnectionActive_ = false;
        serviceSessionUnadopted_ = true;
        initialServiceDiscoveryFinished_ = true;
        if (!restorationIncomplete) setHomeActionError(QStringLiteral("linux_startup_recovery_failed"));
        updateHealthPolling();
        publishConnectionChange();
        return;
    }
    if (result.adapterErrorCode == agent::LinuxStartupRecoveryPendingCode) return;
    if (result.succeeded() && restoreProven) linuxNetworkRestoreResult_.reset();
    if (result.succeeded() && homeActionErrorCode_ == QStringLiteral("linux_startup_recovery_failed"))
        clearHomeActionError();
#endif
    if (reconcileObservedServiceRelease(discovery.protection)) {
        initialServiceDiscoveryFinished_ = true;
        return;
    }
    if (pendingCommand_ == PendingCommand::Stop) {
        (void)applyQueuedStop();
        initialServiceDiscoveryFinished_ = true;
        publishConnectionChange();
        return;
    }
    if (discovery.authorityPrefixPending) {
        serviceSessionPresent_ = true;
        serviceConnectionActive_ = false;
        serviceSessionUnadopted_ = true;
        initialServiceDiscoveryFinished_ = false;
        publishConnectionChange();
        return;
    }
    if (CleanDisconnectEndsServiceRecovery && recoveringService && serviceRecoveryPending() && connectionRequested_ &&
        !discovery.protection.available && result.succeeded() &&
        result.state == agent::LocalAgentConnectionState::Disconnected &&
        !result.selection && result.adapterErrorCode.empty()) {
#if defined(__linux__) && !defined(__ANDROID__)
        if (desktopConnectionIntentEnabled_ && !requireNewLinuxCliSession_) {
            // A restarted agent has no stage or live handle. Rebuild the
            // same staged selection from user storage before another Connect.
            rememberDesktopConnectionIntent();
            if (!core_->adoptServiceOwnedCleanup(false, false)) return;
            connectionRequested_ = false;
            serviceRecoveryRequest_.reset();
            serviceSessionPresent_ = false;
            serviceSessionUnadopted_ = false;
            serviceConnectionActive_ = false;
            initialServiceDiscoveryFinished_ = true;
            enableDesktopConnectionIntent(desktopConnectionIntentSettingsFile_);
            linuxDesktopRestageProfile_ = desktopConnectionIntentToRestore_ &&
                desktopConnectionIntentToRestore_->poolKey.isEmpty();
            if (linuxDesktopRestageProfile_) lifecycleBootstrapFinished_ = false;
            clearHomeActionError();
            updateHealthPolling();
            publishConnectionChange();
            return;
        }
#endif
        // The Linux agent (no typed protection machine, no session journal)
        // has no session to restore after a restart. Settle the lost session
        // exactly like an explicit Stop (Disconnect + Release, then a
        // confirming read), so no leak guard is left behind Start. A service
        // with protection authority keeps its own recovery semantics.
        serviceRecoveryRequest_.reset();
        initialServiceDiscoveryFinished_ = true;
        if (disconnectServiceAndConfirm(false)) {
            updateConfiguredProfile();
            setHomeActionError(QStringLiteral("connect_failed"));
        } else {
            handleUnconfirmedServiceStop();
        }
        updateHealthPolling();
        publishConnectionChange();
        return;
    }
    const bool terminalRestore = recoveringService && serviceRecoveryPending() && connectionRequested_ &&
        result.error == agent::LocalAgentError::None && result.state != agent::LocalAgentConnectionState::Connected &&
        (result.sessionError != agent::LocalAgentSessionError::None ||
            (discovery.protection.available && agent::validProtectionSnapshot(discovery.protection) &&
                discovery.protection.error != agent::protection::ProtectionError::None));
    const bool cleanServiceRestart = ProtectionAuthorityRequiredForAdoption && !runtimeIntent_ &&
        recoveringService && serviceRecoveryPending() && connectionRequested_ && !core_->activeCandidate() &&
        std::chrono::steady_clock::now() - serviceRecoveryStartedAt_ >= 6s &&
        result.succeeded() && result.state == agent::LocalAgentConnectionState::Disconnected;
    if ((terminalRestore || cleanServiceRestart) &&
        core_->adoptServiceOwnedCleanup(false, discovery.protection.observed == agent::ProtectionObservation::Protected)) {
        // A completed startup receipt settles the old handle. The original
        // user request can retry an eligible candidate under the same fence.
        serviceRecoveryRequest_.reset();
        if (!ProtectionAuthorityRequiredForAdoption || runtimeIntent_ || serviceResumeProfileExpired) connectionRequested_ = false;
        ++requestGeneration_;
        serviceSessionPresent_ = false;
        serviceConnectionActive_ = false;
        serviceSessionUnadopted_ = false;
        serviceProtectionSuspended_ = false;
        serviceProtectionTransition_ = false;
        homeConnectionActionPending_ = false;
        if (terminalRestore && !serviceResumeProfileExpired)
            setHomeActionError(result.adapterErrorCode == "engine_start_failure"
                ? QStringLiteral("engine_start_failure") : QStringLiteral("connect_failed"));
        initialServiceDiscoveryFinished_ = true;
        updateHealthPolling();
        publishConnectionChange();
        return;
    }
    if (!result.succeeded()) {
        // One lost health reply retains the established path during its
        // grace. A separate read-only discovery that cannot reach either
        // capabilities or session status confirms a service outage: stop
        // presenting old readiness, while keeping its native handle/intent.
        if (recoveringService && serviceRecoveryPending() && connectionRequested_ &&
            requestGeneration_ == recoveryRequest && diagnosticsCoreEpoch_ == recoveryCoreEpoch &&
            !discovery.capabilities.available && discovery.capabilities.admissionError == agent::LocalAgentError::Unavailable &&
            result.error == agent::LocalAgentError::Unavailable) {
            if (const auto* candidate = core_->activeCandidate())
                (void)core_->refreshServiceOwnedSession(candidate->id, true);
            updateHealthPolling();
        }
        initialServiceDiscoveryFinished_ = true;
        if (!serviceRecoveryPending()) clientLifecycle_->retryInitialization();
        publishConnectionChange();
        return;
    }
    serviceSessionPresent_ = serviceConnecting || serviceRecoveryPending() || result.selection.has_value() ||
        result.state != agent::LocalAgentConnectionState::Disconnected || !result.adapterErrorCode.empty();
    serviceConnectionActive_ = result.state == agent::LocalAgentConnectionState::Connected;
    serviceSessionUnadopted_ = serviceSessionPresent_ && !core_->activeCandidate();
#if defined(__linux__) && !defined(__ANDROID__)
    if (!serviceSessionPresent_) restoreLinuxDesktopConnectionIntent();
#endif
    if (pendingCommand_ == PendingCommand::Stop) {
        (void)applyQueuedStop();
        initialServiceDiscoveryFinished_ = true;
        publishConnectionChange();
        return;
    }
#if defined(__linux__) && !defined(__ANDROID__)
    if (requireNewLinuxCliSession_) {
        // A snapshot can report a live session. The CLI requires its own
        // admitted Connect before entering a hold. A transient IPC loss can
        // still recover through health checks on its existing tunnel handle.
        initialServiceDiscoveryFinished_ = true;
        if (serviceConnectionActive_ && serviceConnectionRecoveryPending() && core_->activeCandidate()) {
            (void)runRuntimeConnectionWork([&] { core_->pollHealth(); });
            reconcileServiceRecoveryObservation();
            updateHealthPolling();
        }
        if (!serviceRecoveryPending()) clientLifecycle_->retryInitialization();
        publishConnectionChange();
        return;
    }
#endif
    // A session the user stopped (cleanup not yet confirmed) is not adopted
    // back as a requested connection; only another explicit action retries.
    if (serviceSessionPresent_ && (((!connectionRequested_ || desktopIntentNeedsAuthority_) && !core_->activeCandidate()) ||
            (serviceRecoveryPending() && connectionRequested_)) &&
        !serviceStopConfirmationExhausted_) {
        const auto observedGeneration = discovery.protection.available && agent::validProtectionSnapshot(discovery.protection) &&
            discovery.protection.error == agent::protection::ProtectionError::None
            ? std::optional(discovery.protection.generation) : std::nullopt;
        auto* control = dynamic_cast<agent::ILocalAgentSessionControl*>(configuredAgent_.get());
        // Runtime reconstruction is discovery-only. Generic Connected/Online
        // cannot manufacture desired intent or fresh native Start authority.
        const bool exactRuntimeReceipt = !runtimeIntent_ || (runtimeAdoptionReceipt_ && runtimeReceipts_ &&
            runtimeReceipts_() == runtimeAdoptionReceipt_ && result.selection &&
            result.selection->profileId == runtimeAdoptionReceipt_->binding.profileId &&
            result.selection->deviceId == runtimeAdoptionReceipt_->binding.deviceId &&
            result.selection->manifestVersion == runtimeAdoptionReceipt_->binding.manifestVersion &&
            result.selection->candidateId == runtimeAdoptionReceipt_->selectionId);
        const bool adopted = exactRuntimeReceipt && control && result.selection && control->adoptServiceSession(result, candidates_, observedGeneration);
        if (adopted && serviceRecoveryPending() && !core_->activeCandidate() &&
            homeActionErrorCode_ == QStringLiteral("service_unavailable")) {
            // After the bounded wait, Connected remains only an ownership
            // hint. Probe read-only before creating another Connecting core
            // generation, so repeated discovery cannot revive the spinner.
            const auto sample = runAgentCall([this] { return configuredAgent_->health(); });
            if (!connectionRequested_ || stopping() || pendingCommand_ == PendingCommand::Stop ||
                requestGeneration_ != recoveryRequest || diagnosticsCoreEpoch_ != recoveryCoreEpoch) return;
            // The real bridge returns a new unexpired grace only after a
            // genuine selection/generation change. The same expired lifetime
            // keeps returning service_unavailable_timeout across adoption.
            const bool nativeFailure = sample.hardFailure &&
                sample.errorCode != "service_unavailable_timeout" &&
                sample.errorCode != "native_health_unavailable_timeout";
            if (!sample.isOnline() && !nativeFailure && sample.errorCode != "service_unavailable") {
                serviceSessionUnadopted_ = true;
                serviceConnectionActive_ = false;
                initialServiceDiscoveryFinished_ = true;
                updateHealthPolling();
                publishConnectionChange();
                return;
            }
        }
        if (adopted &&
            (core_->activeCandidate()
                ? core_->refreshServiceOwnedSession(result.selection->candidateId, !online())
                : core_->adoptServiceOwnedSession())) {
            // SessionStatus adopts ownership, not fresh native readiness. Keep
            // recovery intent visible while pollHealth runs its nested event
            // loop: CLI observers and protection status can run during it.
            serviceSessionUnadopted_ = false;
            serviceProtectionSuspended_ = false;
            serviceProtectionTransition_ = false;
            const bool adoptingNewIntent = acquiringIntent && (!connectionRequested_ || desktopIntentNeedsAuthority_) && !poolConnectRequested_ &&
                !protectedReconnectPending_;
            desktopConnectionIntentToRestore_.reset();
            connectionRequested_ = true;
            desktopIntentNeedsAuthority_ = false;
            ++requestGeneration_;
            // Discovery refreshed the same intent's local handles. Carry its
            // recovery fence across this generation change until native proof.
            if (recoveringService && !adoptingNewIntent) serviceRecoveryRequest_ = requestGeneration_;
            if (discovery.protection.available && agent::validProtectionSnapshot(discovery.protection) &&
                discovery.protection.error == agent::protection::ProtectionError::None &&
                discovery.protection.phase == agent::protection::ProtectionPhase::OnlineProtected &&
                (!initialProtectionRequestBaseline_ ||
                    discovery.protection.generation.machineSessionId != initialProtectionRequestBaseline_->machineSessionId ||
                    discovery.protection.generation.value > initialProtectionRequestBaseline_->value))
                initialProtectionRequestBaseline_ = discovery.protection.generation;
            // New intent crossed the usable protection-prefix gate above.
            // Crash restoration of an existing intent retains its original
            // authority, including when the new read-only prefix was lost.
            if (adoptingNewIntent)
                connectionAuthority_ = discovery.protection.available && agent::validProtectionSnapshot(discovery.protection) &&
                    discovery.protection.error == agent::protection::ProtectionError::None
                    ? std::optional(discovery.protection.generation) : std::nullopt;
            rememberDesktopConnectionIntent();
            (void)runRuntimeConnectionWork([&] { core_->pollHealth(); });
            reconcileServiceRecoveryObservation();
            updateHealthPolling();
        }
    }
    initialServiceDiscoveryFinished_ = true;
    if (!serviceRecoveryPending()) clientLifecycle_->retryInitialization();
    publishConnectionChange();
    // The adopted tunnel was started under an earlier choice.
    if (forbiddenExitActive()) QTimer::singleShot(0, this, &ClientOrchestrator::handleClientLifecycleChange);
}



bool ClientOrchestrator::disconnectServiceAndConfirm([[maybe_unused]] const bool explicitStop)
{
    cancelExitSwitch();
    // This public entry point is a new explicit CLI/manual Stop. Automatic
    // retries use confirmServiceStop() without renewing the budget.
#if defined(__linux__) && !defined(__ANDROID__)
    const auto stopSerial = explicitStop ? QUuid::createUuid().toString(QUuid::WithoutBraces) : QString{};
    if (explicitStop) clearDesktopConnectionIntent(true, stopSerial);
#elif defined(_WIN32)
    // A one-shot CLI invocation shares the user's settings with the GUI.
    // Revoke its sign-in replay before native IPC without loading it first.
    if (explicitStop) clearDesktopConnectionIntent(true);
#endif
    serviceStopConfirmationAttempts_ = 0U;
    serviceStopConfirmationExhausted_ = false;
#if defined(__linux__) && !defined(__ANDROID__)
    linuxExplicitStopPending_ = explicitStop && !ownerStopDeadline_;
    if (linuxExplicitStopPending_) linuxNetworkRestoreResult_.reset();
#endif
    const bool confirmed = confirmServiceStop();
#if defined(__linux__) && !defined(__ANDROID__)
    if (confirmed && explicitStop) {
        const auto settings = desktopConnectionIntentSettingsFile_.isEmpty() ? std::make_unique<QSettings>()
            : std::make_unique<QSettings>(desktopConnectionIntentSettingsFile_, QSettings::IniFormat);
        settings->sync();
        if (settings->value(QString::fromLatin1(LinuxDesktopStopSerialKey)).toString() == stopSerial) {
            settings->setValue(QString::fromLatin1(LinuxDesktopConfirmedStopSerialKey), stopSerial);
            settings->sync();
        }
    }
#endif
    return confirmed;
}

bool ClientOrchestrator::confirmServiceStop()
{
    ++serviceStopConfirmationAttempts_;
    serviceDisconnectError_ = DisconnectError::None;
    if (!sessionControlClientFactory_) {
        serviceDisconnectError_ = DisconnectError::Unavailable;
        return false;
    }
    // Fence and open the service before considering local re-entry. The
    // service may still be running a command whose client reply was lost.
    ++requestGeneration_;
    connectionRequested_ = false;
    homeConnectionActionPending_ = false;
    healthTimer_.stop();
    return completeServiceStopConfirmation(requestServiceOwnerStop(serviceStopConfirmationAttempts_ == 1U));
}

bool ClientOrchestrator::completeServiceStopConfirmation(ServiceStopOutcome outcome)
{
    const bool localBusy = agentCallInFlight() || emittingFromCore_;
    const bool desktopOwnerReceipts = ProtectionAuthorityRequiredForAdoption && desktopConnectionIntentEnabled_;
    if (localBusy && !desktopOwnerReceipts) {
        serviceDisconnectError_ = DisconnectError::Busy;
        return false;
    }
    // A later authenticated status first checks the Stop watermark. If the
    // request never arrived, the owner lane must still dispatch it.
    if (desktopOwnerStopPending_ && !desktopOwnerStopAcknowledged_)
        desktopOwnerStopNeedsDispatch_ = !outcome.confirmed && !outcome.cleanupAccepted;
    const bool nativeConfirmed = outcome.confirmed;
    if (localBusy) outcome.confirmed = false;
    if (outcome.confirmed) {
        if (outcome.releasedProtection) {
            // Production owns the bridge behind a wrapper. A receipt that
            // could not retire its old mutations must never become local
            // Stop success while the core still carries reconnect intent.
            outcome.confirmed = adoptServiceReleaseSnapshot(*outcome.releasedProtection);
        } else {
            const bool alreadyClean = state() == failover::ConnectionState::Disconnected &&
                !core_->canDisconnect() && !core_->automaticRecoveryPending() &&
                core_->protectionState() == failover::ProtectionState::Unprotected;
            outcome.confirmed = core_->adoptServiceOwnedCleanup(false, false) || (!configuredAgent_ && alreadyClean);
        }
    }
    diagnostics::record(diagnostics::Event::ConnectionCommand, {
        {diagnostics::Field::Command, 2U},
        {diagnostics::Field::Operation, outcome.stage},
        {diagnostics::Field::Success, outcome.confirmed},
        {diagnostics::Field::AgentError, static_cast<std::uint64_t>(outcome.session.error)},
        {diagnostics::Field::Error, static_cast<std::uint64_t>(outcome.session.sessionError)},
        {diagnostics::Field::ProtectionError, static_cast<std::uint64_t>(outcome.protectionError)},
    });
    if (desktopOwnerReceipts && outcome.cleanupAccepted)
        setDesktopOwnerStopPending(true, false, true);
    if (desktopOwnerReceipts && nativeConfirmed && !outcome.confirmed) {
        // The service owns the accepted Stop. Any still-running GUI work
        // can only unwind and retire its old handles when it is quiescent.
        acceptPendingDesktopOwnerStop();
        return false;
    }
    if (!outcome.confirmed) {
        // Stop intent also fences health/network-triggered recovery while
        // native confirmation or local cache settlement is being retried.
        serviceProtectionSuspended_ = true;
        serviceProtectionTransition_ = true;
        healthTimer_.stop();
#if defined(__linux__) && !defined(__ANDROID__)
        if (outcome.linuxRestore && outcome.linuxRestore->status != agent::LinuxNetworkRestoreStatus::Restored) {
            serviceDisconnectError_ = DisconnectError::LinuxRestore;
            pendingServiceStop_.reset();
        } else {
            serviceDisconnectError_ = outcome.session.adapterErrorCode == agent::LinuxStartupRecoveryFailedCode
                ? DisconnectError::LinuxStartupRecoveryFailed : DisconnectError::Unconfirmed;
        }
#else
        serviceDisconnectError_ = DisconnectError::Unconfirmed;
#endif
        return false;
    }
    finishServiceStop();
    return true;
}

void ClientOrchestrator::finishServiceStop()
{
    const bool wasCleanupPending = serviceStopCleanupPending();
    pendingCommand_ = PendingCommand::None;
    pendingServiceStop_.reset();
    serviceDisconnectError_ = DisconnectError::None;
    if (desktopOwnerStopPending_) {
        setDesktopOwnerStopPending(false);
        initialServiceDiscoveryFinished_ = true;
    }
#if defined(__linux__) && !defined(__ANDROID__)
    linuxAgentRecoveryAvailable_ = false;
    if (protectionController_) protectionController_->setExternalRecoveryRequired(false);
#endif
    pendingCommandTimer_.stop();
    cancellationRetryTimer_.stop();
    serviceStopConfirmationAttempts_ = 0U;
    serviceStopConfirmationExhausted_ = false;
    serviceStopProtectionRetained_ = false;
    serviceSessionPresent_ = false;
    serviceReconnectPending_ = false;
    serviceConnectionActive_ = false;
    serviceSessionUnadopted_ = false;
    serviceProtectionSuspended_ = false;
    serviceProtectionTransition_ = false;
    servicePauseCacheAdopted_ = false;
    connectionFailure_.clear();
    otherVpnName_.clear();
    const bool hadActionError = !homeActionErrorCode_.isEmpty();
    clearHomeActionError();
    if (wasCleanupPending && !hadActionError) emit homeActionErrorChanged();
    publishConnectionChange();
}

void ClientOrchestrator::handleUnconfirmedServiceStop()
{
    constexpr unsigned MaximumStopConfirmationAttempts = 3U;
#if defined(__linux__) && !defined(__ANDROID__)
    if (serviceDisconnectError_ == DisconnectError::LinuxStartupRecoveryFailed ||
        serviceDisconnectError_ == DisconnectError::LinuxRestore) {
        pendingCommand_ = PendingCommand::None;
        pendingCommandTimer_.stop();
        cancellationRetryTimer_.stop();
        serviceStopConfirmationExhausted_ = true;
        setHomeActionError(serviceDisconnectError_ == DisconnectError::LinuxRestore
            ? QStringLiteral("service_stop_unconfirmed") : QStringLiteral("linux_startup_recovery_failed"));
        updateHealthPolling();
        publishConnectionChange();
        return;
    }
#endif
    if (!desktopConnectionIntentEnabled_ && serviceStopConfirmationAttempts_ < MaximumStopConfirmationAttempts) {
        // This schedules the next counted confirmation after its backoff;
        // it is not a new user Stop and must not send another Release now.
        queueCommand(PendingCommand::Stop, false);
        pendingCommandTimer_.start(2500);
    } else {
        // This only ends GUI retries. Keep authenticated session/cleanup debt
        // and native protection intact; another explicit action may retry it.
        pendingCommand_ = PendingCommand::None;
        pendingCommandTimer_.stop();
        cancellationRetryTimer_.stop();
        serviceStopConfirmationExhausted_ = true;
        // A pending desktop Stop is still checked, and sent again if it was
        // lost, by refreshPendingDesktopOwnerStop().
        serviceDisconnectError_ = desktopOwnerStopPending_ ? DisconnectError::Unconfirmed : DisconnectError::RetriesExhausted;
    }
    setHomeActionError(QStringLiteral("service_stop_unconfirmed"));
    updateHealthPolling();
    publishConnectionChange();
}

void ClientOrchestrator::cancelConnection()
{
    if (serviceStopCleanupPending()) return;
    if (serviceReconnectPending_) {
        stop();
        return;
    }
    cancelExitSwitch();
    if (runtimeIntent_) (void)revokeRuntimeIntent(client_runtime::RuntimeOperationKind::Cancel);
    serviceRecoveryRequest_.reset();
    protectedReconnectPending_ = false;
    protectedReconnectEpoch_.reset();
    pendingProtectedReconnectRequest_.reset();
    const bool poolIntentPending = poolConnectRequested_;
    const bool wasRequested = connectionRequested_;
    poolConnectRequested_ = false;
    connectionRequested_ = false;
    if (wasRequested || poolIntentPending) setDesktopOwnerStopPending(true);
    clearDesktopConnectionIntent();
    ownLocalNetworkRestartRequested_ = false;
    ownLocalNetworkRestageKey_.clear();
    ownLocalNetworkRestageTimer_.stop();
    ++ownLocalNetworkRestageGeneration_;
    splitTunnelExplicitStop_ = true;
    ++splitTunnelUpdateGeneration_;
    splitTunnelRestartPending_ = false;
    splitTunnelStopStarted_ = false;
    splitTunnelUpdateTimer_.stop();
    splitTunnelRestartDeadline_.reset();
    diagnostics::record(diagnostics::Event::ConnectionCommand, {
        {diagnostics::Field::Command, 4},
        {diagnostics::Field::Busy, busy()},
    });
    if (stopping()) return;
    serviceStopConfirmationAttempts_ = 0U;
    serviceStopConfirmationExhausted_ = false;
    if (reentryBlocked() && !(desktopOwnerStopPending_ && !reconnectTeardownInProgress_ &&
        !agentCallInFlight() && !emittingFromCore_) &&
        !(ProtectionAuthorityRequiredForAdoption && desktopConnectionIntentEnabled_ && sessionControlClientFactory_)) {
        queueCommand(PendingCommand::Stop);
        if (!emittingFromCore_) emit connectionChanged();
        cancelPendingServiceConnect();
        return;
    }
    // The attempt already ended (a press that began on CANCEL and was
    // released after it failed): nothing to stop, and the failure message
    // stays.
    if (!canDisconnect() && !desktopOwnerStopPending_) {
        if (poolIntentPending) publishConnectionChange();
        return;
    }
    if (ProtectionAuthorityRequiredForAdoption && desktopConnectionIntentEnabled_)
        desktopOwnerStopNeedsDispatch_ = true;
    performStop();
}

void ClientOrchestrator::performStop()
{
    mobileServiceAdoptionAllowed_ = false;
    poolConnectRequested_ = false;
    // The face stays "Stopping" for the whole teardown; clicks meanwhile
    // neither start a connection nor queue another Stop.
    stopInProgress_ = true;
    if (!emittingFromCore_) emit connectionChanged();
    homeConnectionActionPending_ = false;
    clearHomeActionError();
    if (ProtectionAuthorityRequiredForAdoption && desktopConnectionIntentEnabled_ &&
        sessionControlClientFactory_ && !runtimeIntent_ && !ownerStopDeadline_) {
        ++serviceStopConfirmationAttempts_;
        serviceDisconnectError_ = DisconnectError::None;
        ++requestGeneration_;
        connectionRequested_ = false;
        healthTimer_.stop();
        const auto context = clientLifecycle_->subscriptionGeneration();
        const auto deadline = std::chrono::steady_clock::now() + DesktopOwnerStopExchangeBudget;
        ownerReleaseInFlight_ = true;
        dispatchBoundedAgentWork<ServiceStopOutcome>(this, serviceOwnerStopWork(true, deadline), deadline,
            [this, context](ServiceStopOutcome outcome) {
                ownerReleaseInFlight_ = false;
                if (context == clientLifecycle_->subscriptionGeneration())
                    rememberServiceOwnerStopOutcome(outcome, context);
                else outcome = {};
                if (completeServiceStopConfirmation(std::move(outcome))) {
                    updateConfiguredProfile();
                    updateHealthPolling();
                } else if (!serviceStopCleanupPending()) handleUnconfirmedServiceStop();
                stopInProgress_ = false;
                if (!emittingFromCore_) emit connectionChanged();
            });
        return;
    }
    struct Finish {
        ClientOrchestrator& controller;
        ~Finish()
        {
            controller.stopInProgress_ = false;
            if (!controller.emittingFromCore_) emit controller.connectionChanged();
        }
    } finish{*this};
    if (sessionControlClientFactory_) {
        if (confirmServiceStop()) {
            updateConfiguredProfile();
            updateHealthPolling();
        } else if (!serviceStopCleanupPending()) handleUnconfirmedServiceStop();
        return;
    }
    if (serviceProtectionSuspended_ && protectionController_) {
        (void)releaseOwnedProtection();
        return;
    }
    // Nothing alarming after the user's own stop or cancel.
    ++requestGeneration_;
    connectionRequested_ = false;
    connectionFailure_.clear();
    otherVpnName_.clear();
    (void)runRuntimeConnectionWork([&] { core_->disconnect(); });
    // A healthy tunnel may have kept its original manifest binding during a
    // background refresh. Replace it only after this explicit stop.
    updateConfiguredProfile();
    updateHealthPolling();
    publishConnectionChange();
}

void ClientOrchestrator::retry()
{
    if (runtimeIntent_ && !runtimeIntentCurrent()) return;
    if (applicationResetBusy_ || serviceReconnectPending_) return;
    if (stopping() || serviceStopCleanupPending()) return;
    if (poolSourceActive_ && (ownLocalNetworkStagePending_ || !ownLocalNetworkRestageKey_.isEmpty())) return;
    if (requestedPoolKeyNeedsStaging()) {
        if (!reentryBlocked()) retryConnectionIntent();
        else updateConnectionIntentRetry();
        return;
    }
    const auto ownMetadata=keyPool_?keyPool_->metadataForKey(selectedPoolKeyId_):std::nullopt;
    if (poolSourceActive_ && keyPool_ && ownLocalNetworks_ && ownMetadata && ownMetadata->localNetwork &&
        (ownLocalNetworkRoutesRejected_ || (!online() && !busy()))) {
        const auto key = selectedPoolKeyId_;
        const auto server = selectedPoolServerId_;
        const auto stopFence = splitTunnelUpdateGeneration_;
        const auto retryStillCurrent = [&] {
            return stopFence == splitTunnelUpdateGeneration_ && !stopping() && pendingCommand_ != PendingCommand::Stop &&
                poolSourceActive_ && selectedPoolKeyId_ == key && selectedPoolServerId_ == server &&
                !poolConnectionPending() && ownLocalNetworkRestageKey_.isEmpty();
        };
        if (!runtimeIntent_ && (!connectionRequested_ || desktopIntentNeedsAuthority_ || !connectionAuthority_) &&
            !captureInitialProtectionBaseline()) return;
        if (!retryStillCurrent()) return;

        bool changed = false;
        if (!keyPool_->updateLocalNetworkRoutes(key, server, {}, 0, changed) || !retryStillCurrent()) return;
        // Admit the request for this key before staging. Stop clears the live
        // request and the queued restage, even if a stage reply is still due.
        ++requestGeneration_;
        splitTunnelExplicitStop_ = false;
        connectionRequested_ = true;
        desktopIntentNeedsAuthority_ = false;
        desktopConnectionIntentToRestore_.reset();
        requestedPoolKey_ = key;
        ownLocalNetworkRestageKey_ = key;
        ownLocalNetworkRestartRequested_ = true;
        ownLocalNetworkRestageGeneration_ = requestGeneration_;
        ownLocalNetworkRestageDeadline_ = std::chrono::steady_clock::now() + 45s;
        rememberDesktopConnectionIntent(key);
        ownLocalNetworkRestageTimer_.start(100);
        ownLocalNetworks_->invalidateRoster();
        return;
    }
    splitTunnelExplicitStop_ = false;
    const bool retryingCleanup = serviceStopConfirmationExhausted_;
    serviceStopConfirmationAttempts_ = 0U;
    serviceStopConfirmationExhausted_ = false;
    if (retryingCleanup) {
        serviceProtectionSuspended_ = false;
        serviceProtectionTransition_ = false;
    }
    refreshSplitTunnelPolicy();
    if (!hasForeignVpnConflict()) clearHomeActionError();
    homeConnectionActionPending_ = true;
    updateLocalPolling();
    diagnostics::record(diagnostics::Event::ConnectionCommand, {
        {diagnostics::Field::Command, 3},
        {diagnostics::Field::Ready, !awaitingConfiguredAgent_},
    });
    if (awaitingConfiguredAgent_) {
        homeConnectionActionPending_ = false;
        setHomeActionError(clientProfileReady()
            ? QStringLiteral("service_unavailable") : QStringLiteral("activation_required"));
        updateLocalPolling();
        return;
    }
    if (reentryBlocked()) {
        queueCommand(PendingCommand::Retry);
        return;
    }
    performRetry();
}

void ClientOrchestrator::performRetry()
{
    if (serviceReconnectPending_) return;
    if (runtimeIntent_ && !runtimeIntentCurrent()) return;
    if (requestedPoolKeyNeedsStaging()) {
        updateConnectionIntentRetry();
        return;
    }
    serviceRecoveryRequest_.reset();
    mobileServiceAdoptionAllowed_ = true;
    if (clientPolicyRestricted()) {
        homeConnectionActionPending_ = false;
        setHomeActionError(QStringLiteral("connect_failed"));
        publishConnectionChange(); return;
    }
    connectionFailure_.clear();
    if (refreshForeignVpnConflict()) {
        homeConnectionActionPending_ = false;
        if (!hasForeignVpnConflict()) setHomeActionError(QStringLiteral("other_vpn"));
        if (ProtectionAuthorityRequiredForAdoption && !runtimeIntent_ && sessionControlClientFactory_) {
            if (connectionRequested_ || captureInitialProtectionBaseline()) {
                connectionRequested_ = true;
                rememberDesktopConnectionIntent();
            }
            if (core_->activeCandidate())
                (void)runRuntimeConnectionWork([&] { core_->onForeignVpnDetected(); });
        } else {
            connectionRequested_ = false;
            disconnectForForeignVpn();
        }
        updateHealthPolling();
        publishConnectionChange();
        return;
    }
    if (runtimeIntent_ && !runtimeIntentCurrent()) return;
    if (!runtimeIntent_ && (!connectionRequested_ || desktopIntentNeedsAuthority_ || !connectionAuthority_) &&
        !captureInitialProtectionBaseline()) return;
    ++requestGeneration_;
    connectionRequested_ = true;
    rememberDesktopConnectionIntent();
    if (!configureMobileServiceFailover()) {
        connectionRequested_ = false;
        homeConnectionActionPending_ = false;
        setHomeActionError(QStringLiteral("connect_failed"));
        publishConnectionChange();
        return;
    }
    (void)runRuntimeConnectionWork([&] { core_->retry(); });
    if (applyQueuedStop()) {
        return;
    }
    if (!ProtectionAuthorityRequiredForAdoption && !otherVpnName_.isEmpty() && protectedReconnectPending_)
        disconnectForForeignVpn();
    (void)runRuntimeConnectionWork([&] { core_->pollHealth(); });
    if (applyQueuedStop()) {
        return;
    }
    updateHealthPolling();
    publishConnectionChange();
}

bool ClientOrchestrator::protectionBlocksConnectionWork() const
{
    if (desktopOwnerStopPending_ || serviceReconnectPending_) return true;
    if (!serviceProtectionSuspended_) return false;
    if (ProtectionAuthorityRequiredForAdoption && connectionRequested_ && !runtimeIntent_ &&
        !pendingNormalReconnectRelease_ && !serviceProtectionTransition_ && protectionController_) {
        const auto phase = protectionController_->phase();
        if (phase == QStringLiteral("recovery_protected") || phase == QStringLiteral("safe_mode_protected"))
            return false;
    }
    return true;
}

bool ClientOrchestrator::reentryBlocked() const noexcept
{
    return reconnectTeardownInProgress_ || agentCallInFlight() || emittingFromCore_ ||
        protectionBlocksConnectionWork();
}

void ClientOrchestrator::queueCommand(const PendingCommand command, const bool requestOwnerStop)
{
    // The latest command wins. A queued stop also takes effect at once for
    // everything the controller would otherwise start on its own: the
    // attempt gate and the cancel probe refuse to continue, and no
    // reconnect is requested.
    pendingCommand_ = command;
    pendingCommandGeneration_ = requestGeneration_;
    if (command == PendingCommand::Stop) {
        connectionRequested_ = false;
        protectedReconnectPending_ = false;
        protectedReconnectEpoch_.reset();
        pendingProtectedReconnectRequest_.reset();
        if (requestOwnerStop) (void)requestServiceOwnerStop();
    }
    if (!pendingCommandTimer_.isActive()) {
        // Explicit: a Stop confirmation retry arms this timer with 2.5 s.
        pendingCommandTimer_.start(50);
    }
}

bool ClientOrchestrator::applyQueuedStop()
{
    if (pendingNormalReconnectRelease_) {
        settleNormalReconnectRelease();
        return true;
    }
    if (pendingCommand_ == PendingCommand::Stop && agentCallInFlight()) (void)requestServiceOwnerStop();
    if (pendingCommand_ != PendingCommand::Stop || agentCallInFlight() || emittingFromCore_) {
        return false;
    }
    runPendingCommand();
    return true;
}

void ClientOrchestrator::runPendingCommand()
{
    if (pendingCommand_ == PendingCommand::None) {
        return;
    }
    if (reentryBlocked() && !(pendingCommand_ == PendingCommand::Stop && !agentCallInFlight() && !emittingFromCore_)) {
        pendingCommandTimer_.start(50);
        return;
    }
    pendingCommandTimer_.stop();
    const PendingCommand command =
        std::exchange(pendingCommand_, PendingCommand::None);
    // A Start/Retry belongs to the request it was clicked against. If that
    // request has ended (failed, cancelled) or another one began meanwhile,
    // replaying it would start a connection nobody asked for now.
    const bool sameRequest = pendingCommandGeneration_ == requestGeneration_;
    const bool explicitStart = std::exchange(pendingStartExplicit_, false);
    switch (command) {
    case PendingCommand::Start:
        if (sameRequest && !awaitingConfiguredAgent_) {
            performStart(explicitStart);
        }
        break;
    case PendingCommand::Stop:
        performStop();
        break;
    case PendingCommand::Retry:
        if (sameRequest && !awaitingConfiguredAgent_) {
            performRetry();
        }
        break;
    case PendingCommand::None:
        break;
    }
}

bool ClientOrchestrator::attemptAllowed()
{
    if (runtimeIntent_ && !runtimeIntentCurrent()) return false;
#if defined(__linux__) && !defined(__ANDROID__)
    if (reconcileExternalLinuxDesktopStop()) return false;
#endif
    if (pendingCommand_ == PendingCommand::Stop || desktopOwnerStopPending_) {
        return false;
    }
    if (pendingNormalReconnectRelease_) return false;
    if (auto* control = dynamic_cast<agent::ILocalAgentSessionControl*>(configuredAgent_.get()))
        control->setReconnectAuthority(connectionAuthority_);
    if (protectedReconnectPending_ && protectedReconnectMode_ == agent::protection::ProtectionMode::Normal &&
        sessionControlClientFactory_) {
        // A failed candidate can be followed by another one synchronously,
        // before the periodic status tick. An already released service lease
        // must fence that next Connect rather than grant another Normal window.
        const bool wasEmitting = emittingFromCore_;
        emittingFromCore_ = true;
        bool retainedProtectionConfirmed = false;
        const bool released = observeNormalReconnectRelease(&retainedProtectionConfirmed);
        emittingFromCore_ = wasEmitting;
        // A lost status reply cannot grant a fresh connection/window after a
        // possibly terminal service error. Keep the retry fenced until the
        // original retained protected state is positively confirmed.
        if (released || (protectedReconnectMode_ == agent::protection::ProtectionMode::Normal &&
                !retainedProtectionConfirmed) || pendingCommand_ == PendingCommand::Stop) return false;
    }
    if (!refreshForeignVpnConflict()) return true;
    homeConnectionActionPending_ = false;
    if (!hasForeignVpnConflict()) setHomeActionError(QStringLiteral("other_vpn"));
    return false;
}

void ClientOrchestrator::installCoreHooks(
    failover::FailoverController& core)
{
    core.setServiceOwnerStopProbe([this] { return desktopOwnerStopPending_ && sessionControlClientFactory_; });
    core.setAttemptGate([this] { return attemptAllowed(); });
    core.setRecoveryDecisionInterceptor([this, target = &core] {
        if (core_.get() != target || pendingCommand_ == PendingCommand::Stop || !connectionRequested_) return true;
        const bool wasEmitting = emittingFromCore_;
        emittingFromCore_ = true;
        struct Finish { bool& flag; bool previous; ~Finish() { flag = previous; } } finish{emittingFromCore_, wasEmitting};
        return reconcileServiceReleaseBeforeRecovery(true);
    });
    core.setHealthDecisionInterceptor([this, target = &core](const failover::HealthSnapshot& sample) {
        if (desktopOwnerStopPending_ || stopping()) return true;
#if defined(__ANDROID__)
        if (core_.get() == target && reconcileMobileServiceUserStop()) return true;
#endif
#if defined(__linux__) && !defined(__ANDROID__)
        if (core_.get() == target && reconcileExternalLinuxDesktopStop()) return true;
#endif
        if (sample.isOnline() || core_.get() != target ||
            sample.errorCode == "service_unavailable" || sample.errorCode == "service_unavailable_timeout") return false;
        // Stop may finish inside the health call. In particular, cancelling a
        // restored watchdog can leave ConnectDeadlineExceeded instead of an
        // initial UNKNOWN sample. Check the fresh service generation before
        // either result can tear down the old path and Connect a fallback.
        const bool wasEmitting = emittingFromCore_;
        emittingFromCore_ = true;
        struct Finish { bool& flag; bool previous; ~Finish() { flag = previous; } } finish{emittingFromCore_, wasEmitting};
        if (reconcileServiceReleaseBeforeRecovery(true)) return true;
        if (connectionRequested_ && serviceRecoveryPending() && sample.hardFailure &&
            sample.errorCode == "native_health_unavailable_timeout" && core_->adoptServiceOwnedCleanup(false, false)) {
            // Healthy IPC with no restored native session expires the same
            // ten-second bridge grace as an IPC outage. End presentation
            // read-only before failover could Disconnect the service restore.
            serviceSessionUnadopted_ = true;
            serviceConnectionActive_ = false;
            homeConnectionActionPending_ = false;
            setHomeActionError(QStringLiteral("service_unavailable"));
            return true;
        }
        return false;
    });
    core.setProtectedAttemptVeto([this] {
        // FailoverController's ordinary attempt gate may release protection on
        // refusal. Own-route barriers must use its explicit protected veto.
        return clientPolicyRestricted() || (poolSourceActive_ && (ownLocalNetworkRoutesRejected_ ||
            !ownLocalNetworkRestageKey_.isEmpty() || ownLocalNetworkStagePending_));
    });
    core.setRetainProtectionOnRefusal([this] {return ownLocalNetworkRouteBarrier();});
    core.setCancelProbe([this] {
        return (runtimeIntent_ && !runtimeIntentCurrent()) || stopping() || desktopOwnerStopPending_ ||
            (standbyWorkStillCurrent_ && !standbyWorkStillCurrent_());
    });
    core.setStandbyWorkObserver([this, target = &core](const auto generation,
        const auto handle, const bool requireEgressProof) {
        queueStandbyWork(target, generation, handle, requireEgressProof);
    });
    // Busy states are published before the blocking work they announce. QML
    // reacting to the signal cannot re-enter the controller meanwhile: every
    // command arriving under emittingFromCore_ is queued.
    core.setStateObserver([this, target = &core] {
        if (core_.get() != target || emittingFromCore_) {
            return;
        }
        emittingFromCore_ = true;
        struct Reset {
            bool& flag;
            ~Reset() { flag = false; }
        } reset{emittingFromCore_};
        if (target->state() == failover::ConnectionState::Online) updateConnectionIntentRetry();
        recordPrimaryReadyNotification();
        emit connectionChanged();
    });
}

void ClientOrchestrator::queueStandbyWork(failover::FailoverController* target,
    const std::uint64_t generation, const failover::TunnelHandle handle,
    const bool requireEgressProof)
{
    const auto request = requestGeneration_;
    const auto profile = configuredProfile_;
    const auto poolKey = selectedPoolKeyId_;
    const auto poolSource = poolSourceActive_;
    const auto coreEpoch = diagnosticsCoreEpoch_;
    const auto current = [this, target, request, profile, poolKey, poolSource, coreEpoch] {
        return (!runtimeIntent_ || runtimeIntentCurrent()) && core_.get() == target && diagnosticsCoreEpoch_ == coreEpoch &&
            requestGeneration_ == request && configuredProfile_ == profile &&
            selectedPoolKeyId_ == poolKey && poolSourceActive_ == poolSource &&
            connectionRequested_ &&
            !stopping() && pendingCommand_ != PendingCommand::Stop;
    };
    // The primary-ready signal and its caller's final diagnostic complete
    // before this task starts discovery or creates any optional reserve.
    QTimer::singleShot(0, this, [this, target, current, generation, handle, requireEgressProof] {
        if (!current() || target->activeGeneration() != generation || reentryBlocked()) return;
        {
            emittingFromCore_ = true;
            // FailoverController checks the queued handle and generation before
            // standby work and around reserve reads. A committed promotion
            // advances that generation under this same request.
            standbyWorkStillCurrent_ = current;
            struct Reset {
                ClientOrchestrator& controller;
                ~Reset() {
                    controller.standbyWorkStillCurrent_ = {};
                    controller.emittingFromCore_ = false;
                }
            } reset{*this};
            target->runDeferredStandbyWork(generation, handle, requireEgressProof);
            if (current()) publishConnectionChange();
        }
        (void)applyQueuedStop();
    });
}

QString ClientOrchestrator::formatAccessKeyInput(const QString& text)
{
    return QString::fromStdString(
        client::normalizeAccessKeyInput(text.toStdString()));
}

bool ClientOrchestrator::isCompleteAccessKey(const QString& text)
{
    return client::isCompleteAccessKeyInput(text.toStdString());
}

bool ClientOrchestrator::isAccessKeyInputRejected(const QString& text)
{
    if (isCompleteAccessKey(text)) {
        return false;
    }
    const auto normalized = client::normalizeAccessKeyInput(text.toStdString());
    const auto characters = static_cast<std::size_t>(std::count_if(
        normalized.begin(), normalized.end(), [](const char character) {
            return character != '-';
        }));
    // One endpoint is a complete key too. Waiting for the two-endpoint
    // maximum would conceal checksum errors in every shorter key.
    return characters == client::AccessKeyOneEndpointCharacters ||
        characters >= client::AccessKeyTwoEndpointCharacters;
}



bool ClientOrchestrator::friendInviteTrialStatusSupported() const noexcept
{
    return client::currentFriendInviteClientCapabilities().signedTrialStatus;
}

bool ClientOrchestrator::applicationInviteRedemptionSupported() const noexcept
{
    return client::currentFriendInviteClientCapabilities().applicationInviteRedemption;
}

int ClientOrchestrator::accessKeyInputLength()
{
    // Length of a fully typed key as the field shows it, separators included.
    // Derived rather than written down so the form cannot disagree with the
    // parser about when the user has finished typing.
    const std::size_t groups =
        (client::AccessKeyCharacters + client::AccessKeyGroupCharacters - 1U) /
        client::AccessKeyGroupCharacters;
    return static_cast<int>(client::AccessKeyCharacters + groups - 1U);
}

void ClientOrchestrator::activateWithAccessKey(const QString& accessKey)
{
    if (applicationResetBusy_) return;
    clearHomeActionError();
    clientLifecycle_->activate(accessKey);
}

void ClientOrchestrator::beginNewAccessKey()
{
    // Editing a key never tears down an active tunnel or revokes a device.
    if (!applicationResetBusy_ && !canDisconnect()) {
        (void)discardPendingDesktopRestore();
        clearHomeActionError();
        clientLifecycle_->beginNewAccessKey();
    }
}

void ClientOrchestrator::recoverClient()
{
    if (applicationResetBusy_) return;
    clearHomeActionError();
    clientLifecycle_->recover();
}

bool ClientOrchestrator::clientCanDeactivate() const noexcept
{
    // The peers go away with the device, so never under a live tunnel.
    return !applicationResetBusy_ && !canDisconnect() && clientLifecycle_->canDeactivate();
}

void ClientOrchestrator::deactivateClient()
{
    if (clientCanDeactivate()) {
        (void)discardPendingDesktopRestore();
        clientLifecycle_->deactivate();
    }
}

bool ClientOrchestrator::clientPendingDeactivation() const noexcept
{ return clientLifecycle_->pendingDeactivation(); }
void ClientOrchestrator::finishClientDeactivation()
{ if (!applicationResetBusy_ && !canDisconnect()) clientLifecycle_->finishDeactivation(); }
void ClientOrchestrator::cancelClientDeactivation()
{ if (!applicationResetBusy_ && !canDisconnect()) clientLifecycle_->cancelDeactivation(); }

void ClientOrchestrator::replaceAccessKey(const QString& accessKey)
{
    if (clientCanDeactivate() && isCompleteAccessKey(accessKey)) {
        (void)discardPendingDesktopRestore();
        clientLifecycle_->deactivate(accessKey);
    }
}



bool ClientOrchestrator::clientCanSwitchAccount() const noexcept
{
    // A key change replaces the profile under the tunnel, so never live.
    return !applicationResetBusy_ && !canDisconnect() && clientLifecycle_->canSwitchAccount();
}

QString ClientOrchestrator::clientAccountError() const
{
    return clientLifecycle_->accountError();
}

bool ClientOrchestrator::canResetLocalKeys() const noexcept
{
    return !canDisconnect() && !busy() && clientLifecycle_->canResetSavedAccounts();
}

void ClientOrchestrator::resetLocalKeys()
{
    if (canResetLocalKeys()) clientLifecycle_->resetSavedAccounts();
}

bool ClientOrchestrator::resetApplicationData(QObject* splitDrafts, QObject* preferences, QObject* routingRules)
{
    if (applicationResetBusy_) return false;
    applicationResetBusy_ = true;
    applicationResetSignoutStarted_ = false;
    applicationResetLocalDataCleared_ = false;
    applicationResetRulesError_.reset();
    applicationResetError_.clear();
    applicationResetDrafts_ = splitDrafts;
    applicationResetPreferences_ = preferences;
    applicationResetRoutingRules_ = routingRules;
    applicationResetDeadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    if (keyPool_) {
        keyPool_->setConnectionActive(true);
        keyPool_->cancelInstaller();
    }
    emit applicationResetChanged();
    emit clientLifecycleChanged();
    stop();
    QTimer::singleShot(0, this, &ClientOrchestrator::continueApplicationReset);
    return true;
}

void ClientOrchestrator::continueApplicationReset()
{
    if (!applicationResetBusy_) return;
    if (std::chrono::steady_clock::now() >= applicationResetDeadline_) {
        finishApplicationReset(QStringLiteral("work_pending"));
        return;
    }
    if (reentryBlocked() || stopping() || poolConnectionPending() ||
        (keyPool_ && keyPool_->busy()) || clientLifecycle_->busy()) {
        QTimer::singleShot(50, this, &ClientOrchestrator::continueApplicationReset);
        return;
    }
    if (canDisconnect()) {
        finishApplicationReset(QStringLiteral("disconnect_failed"));
        return;
    }
    if (!applicationResetLocalDataCleared_) {
        bool cleared = false;
        if (applicationResetDrafts_ &&
            (!QMetaObject::invokeMethod(applicationResetDrafts_, "clearDrafts", Qt::DirectConnection,
                Q_RETURN_ARG(bool, cleared)) || !cleared)) {
            finishApplicationReset(QStringLiteral("split_drafts"));
            return;
        }
        retireConfiguredProfile();
        setPoolSourceActive(false);
        selectedPoolKeyId_.clear();
        selectedPoolServerId_.clear();
        poolConnectRequested_ = false;
        connectionRequested_ = false;
        ++requestGeneration_;
        // Reset must leave local mode without staging an operator profile
        // that is about to be removed by sign-out.
        if (!clientLifecycle_->setLocalSourceActive(false, false)) {
            finishApplicationReset(QStringLiteral("source"));
            return;
        }
        if (keyPool_) {
            keyPool_->setConnectionActive(false);
            keyPool_->setTunnelUp(false);
            const bool catalogCleared = keyPool_->clearCatalog();
            keyPool_->setConnectionActive(true);
            if (!catalogCleared) {
                finishApplicationReset(QStringLiteral("key_catalog"));
                return;
            }
            keyPool_->resetInstaller();
        }
        applicationResetLocalDataCleared_ = true;
        emit keyPoolChanged();
        emit routeDataChanged();
    }
    const auto lifecycleState = clientLifecycle_->state();
    if (applicationResetSignoutStarted_) {
        if (!clientLifecycle_->error().isEmpty() && clientLifecycle_->error() != QStringLiteral("none")) {
            finishApplicationReset(QStringLiteral("operator_signout"));
            return;
        }
        applicationResetSignoutStarted_ = false;
    }
    if (clientLifecycle_->configured() && lifecycleState != QStringLiteral("unenrolled") &&
        lifecycleState != QStringLiteral("revoked")) {
        if (!clientLifecycle_->canDeactivate()) {
            finishApplicationReset(QStringLiteral("operator_signout"));
            return;
        }
        applicationResetSignoutStarted_ = true;
        clientLifecycle_->deactivate();
        QTimer::singleShot(50, this, &ClientOrchestrator::continueApplicationReset);
        return;
    }
    const auto reset = [](QObject* const owner) {
        bool done = false;
        return !owner || (QMetaObject::invokeMethod(owner, "reset", Qt::DirectConnection,
            Q_RETURN_ARG(bool, done)) && done);
    };
    // Rules and split tunneling in use are released through the VPN service.
    // They follow the keys and never stop the rest: a service that does not
    // answer must not leave the keys or the other settings behind.
    if (!applicationResetRulesError_)
        applicationResetRulesError_ = reset(applicationResetRoutingRules_) ? QString{} : QStringLiteral("routing_rules");
    if ((applicationResetRoutingRules_ && applicationResetRoutingRules_->property("applyPending").toBool()) ||
        (applicationResetDrafts_ && applicationResetDrafts_->property("mutationPending").toBool())) {
        QTimer::singleShot(50, this, &ClientOrchestrator::continueApplicationReset);
        return;
    }
    auto error = *applicationResetRulesError_;
    if (applicationResetRoutingRules_ && !applicationResetRoutingRules_->property("error").toString().isEmpty())
        error = QStringLiteral("routing_rules");
    if (!reset(applicationResetDrafts_) && error.isEmpty()) error = QStringLiteral("split_policy");
    if (!reset(applicationResetPreferences_) && error.isEmpty()) error = QStringLiteral("preferences");
    if (!error.isEmpty()) {
        finishApplicationReset(std::move(error));
        return;
    }
    managedProtocolPin_.clear();
    entryPool_.clear();
    routePreferenceError_.clear();
    finishApplicationReset(diagnosticsEraser_ && !diagnosticsEraser_() ? QStringLiteral("diagnostics") : QString{});
}

void ClientOrchestrator::finishApplicationReset(QString error)
{
    applicationResetBusy_ = false;
    applicationResetError_ = std::move(error);
    applicationResetDrafts_.clear();
    applicationResetPreferences_.clear();
    applicationResetRoutingRules_.clear();
    emit applicationResetChanged();
    emit clientLifecycleChanged();
    publishConnectionChange();
}

void ClientOrchestrator::switchClientAccount(const QString& id)
{
    if (clientCanSwitchAccount()) {
        (void)discardPendingDesktopRestore();
        clientLifecycle_->switchAccount(id);
    }
}

void ClientOrchestrator::addAccessKey(const QString& accessKey)
{
    if (clientCanSwitchAccount()) {
        if (isCompleteAccessKey(accessKey)) (void)discardPendingDesktopRestore();
        clientLifecycle_->addAccount(accessKey);
    }
}

void ClientOrchestrator::setClientAccounts(std::shared_ptr<ClientAccounts> accounts)
{
    clientLifecycle_->setAccounts(std::move(accounts));
}

void ClientOrchestrator::setRuntimeStorageMutationAdmission(ClientLifecycleController::AccountMutationAdmission admission)
{
    clientLifecycle_->setStorageMutationAdmission(std::move(admission));
}





void ClientOrchestrator::importSignedProfileText(const QString& document)
{
    if (applicationResetBusy_) return;
    clientLifecycle_->importProfileText(document);
}

void ClientOrchestrator::importSignedProfileFile(const QUrl& file)
{
    if (applicationResetBusy_) return;
    clientLifecycle_->importProfileFile(file);
}

void ClientOrchestrator::prepareOfflineProfileRequest()
{
    if (applicationResetBusy_) return;
    clientLifecycle_->prepareOfflineProfileRequest();
}

void ClientOrchestrator::startClientLifecycle(const bool observational)
{
    clientLifecycle_->start(observational);
}

#if defined(__linux__) && !defined(__ANDROID__)
QString ClientOrchestrator::linuxStartupRecoveryStatus()
{
    if (!sessionControlClientFactory_) return {};
    const auto factory = sessionControlClientFactory_;
    const auto result = runAgentCall([factory] {
        struct RestoreDeadline {
            agent::LinuxAgentClock::time_point previous;
            ~RestoreDeadline() { agent::linuxOwnerReleaseDeadline = previous; }
        } restore{agent::linuxOwnerReleaseDeadline};
        agent::linuxOwnerReleaseDeadline = (std::min)(restore.previous,
            agent::LinuxAgentClock::now() + agent::LinuxOwnerReleaseExchange);
        auto client = factory();
        return client ? client->sessionStatus() : agent::LocalAgentSessionResult{};
    });
    if (result.adapterErrorCode == agent::LinuxStartupRecoveryFailedCode)
        return linuxStartupRecoveryFailureMessage();
    if (result.adapterErrorCode == agent::LinuxStartupRecoveryPendingCode)
        return tr("The VPN service is checking for leftover tunnel state.");
    return {};
}

QString ClientOrchestrator::linuxStartupRecoveryFailureMessage()
{
    return tr("VPN recovery failed. Press Stop, choose Restore internet access, or run devour-cli disconnect.");
}

QString ClientOrchestrator::linuxNetworkRestoreFailureMessage() const
{
    using enum agent::LinuxNetworkRestoreStatus;
    if (!linuxNetworkRestoreResult_) return {};
    switch (linuxNetworkRestoreResult_->status) {
    case Restored: return {};
    case Denied: return tr("Permission to restore internet access was denied.");
    case Unavailable: return tr("The VPN network restoration service could not be reached.");
    case Incomplete: {
        QStringList remaining;
        for (const auto& name : linuxNetworkRestoreResult_->remaining) remaining.push_back(QString::fromStdString(name));
        return tr("Devour could not remove or verify these network objects: %1").arg(remaining.join(QStringLiteral(", ")));
    }
    }
    return {};
}

QString ClientOrchestrator::linuxNetworkRestoreStatusCode() const
{
    using enum agent::LinuxNetworkRestoreStatus;
    if (!linuxNetworkRestoreResult_) return {};
    switch (linuxNetworkRestoreResult_->status) {
    case Restored: return QStringLiteral("restored");
    case Denied: return QStringLiteral("denied");
    case Unavailable: return QStringLiteral("unavailable");
    case Incomplete: return QStringLiteral("incomplete");
    }
    return {};
}
#endif

void ClientOrchestrator::setMobileApplicationActive(const bool active)
{
    if (mobileApplicationActive_ == active) return;
    mobileApplicationActive_ = active;
    if (!active) networkEventRetryTimer_.stop();
    clientLifecycle_->setMobileApplicationActive(active);
    updateHealthPolling();
    if (active) {
        // The Android service owns the tunnel and validity while Qt sleeps.
        // Reconcile its current state before the next visible user command.
        refreshServiceSession();
        pollNetworkChanges();
    }
}

void ClientOrchestrator::suspendBackgroundWorkForMemoryLimit()
{
    // Trim optional presentation work only. Health, network recovery, Stop,
    // activation and signed security authority must continue to operate.
    diagnosticsTimer_.stop();
    clientLifecycle_->suspendBackgroundWork();
    activeDiagnosticsIntervalMs_ = 15000;
    diagnosticsTimer_.start(localPollingDormant() ? 60000 : activeDiagnosticsIntervalMs_);
    updateHealthPolling();
}

void ClientOrchestrator::resetPrototypeForTesting()
{
    invalidateReleaseObservation();
    reconnectTeardownInProgress_ = false;
    protectedReconnectPending_ = false;
    protectedReconnectEpoch_.reset();
    pendingProtectedReconnectRequest_.reset();
    protectedReconnectOrigin_ = {};
    serviceProtectionTransition_ = false; serviceProtectionSuspended_ = false; servicePauseCacheAdopted_ = false;
    connectionRequested_ = false;
    serviceConnectionActive_ = false;
    pendingCommand_ = PendingCommand::None;
    pendingCommandTimer_.stop();
    connectionFailure_.clear();
    otherVpnName_.clear();
    if (core_ != nullptr
        && core_->state() != failover::ConnectionState::Disconnected) {
        (void)runRuntimeConnectionWork([&] { core_->disconnect(); });
    }

    core_.reset();
    agentAdapter_.reset();
    testMultiTunnelAgent_ = nullptr;
    configuredAgent_.reset();
    failoverPersistenceRuntime_.reset();
    configuredProfile_.reset();
    configuredPersistentCore_ = false;
#if DEVOUR_ENABLE_DEMO_MODE
    if (testPrototypeAgent_ != nullptr) {
        activeAgent_ = testPrototypeAgent_;
        setAwaitingConfiguredAgent(false);
    } else {
        activeAgent_ = &fakeAgent_;
        setAwaitingConfiguredAgent(false);
    }
#else
    if (testPrototypeAgent_ != nullptr) {
        activeAgent_ = testPrototypeAgent_;
        setAwaitingConfiguredAgent(false);
    } else {
        activeAgent_ = &unavailableAgent_;
        setAwaitingConfiguredAgent(true);
    }
#endif
    networkChangeTimer_.stop();
    networkEventRetryTimer_.stop();
    networkEventPending_ = false;
#if DEVOUR_ENABLE_DEMO_MODE
    fakeAgent_.reset();
#endif
    managedProtocolPin_.clear();
    entryPool_.clear();
    routePreferenceError_.clear();
    rebuildCore();
    updateHealthPolling();
    publishConnectionChange();
}

void ClientOrchestrator::setPrototypeAgentForTesting(
    failover::IVpnAgent& agent)
{
    if (core_ != nullptr &&
        core_->state() != failover::ConnectionState::Disconnected) {
        (void)runRuntimeConnectionWork([&] { core_->disconnect(); });
    }
    testPrototypeAgent_ = &agent;
    testMultiTunnelAgent_ = nullptr;
    activeAgent_ = testPrototypeAgent_;
    setAwaitingConfiguredAgent(false);
    configuredAgent_.reset();
    configuredProfile_.reset();
    configuredPersistentCore_ = false;
    rebuildCore();
    updateHealthPolling();
    publishConnectionChange();
}

void ClientOrchestrator::setPrototypeClockForTesting(const failover::IClock* clock)
{
    if (configuredAgent_ || connectionRequested_) return;
    testPrototypeClock_ = clock;
    rebuildCore();
}

void ClientOrchestrator::setPrototypeMultiTunnelAgentForTesting(
    failover::IMultiTunnelAgent& agent)
{
    if (core_ != nullptr &&
        core_->state() != failover::ConnectionState::Disconnected) {
        (void)runRuntimeConnectionWork([&] { core_->disconnect(); });
    }
    testMultiTunnelAgent_ = &agent;
    testPrototypeAgent_ = nullptr;
    activeAgent_ = &unavailableAgent_;
    setAwaitingConfiguredAgent(false);
    configuredAgent_.reset();
    configuredProfile_.reset();
    configuredPersistentCore_ = false;
    rebuildCore();
    updateHealthPolling();
    publishConnectionChange();
}

void ClientOrchestrator::setOpenVpnLanStatusForTesting(
    agent::OpenVpnLanStatus status)
{
    openVpnLanStatus_ = std::move(status);
    openVpnLanStatusKnown_ = true;
    openVpnLanStatusAttempted_ = true;
    openVpnLanBusy_ = false;
    openVpnLanError_ = safeOpenVpnLanError(openVpnLanStatus_);
    emit openVpnLanChanged();
}

void ClientOrchestrator::scriptConnectResultsForTesting(
    const std::string& candidateId,
    std::vector<failover::AgentConnectResult> results)
{
#if DEVOUR_ENABLE_DEMO_MODE
    fakeAgent_.scriptConnectResults(
        candidateId, std::move(results));
#else
    static_cast<void>(candidateId);
    static_cast<void>(results);
#endif
}

void ClientOrchestrator::submitHealthSampleForTesting(
    const failover::HealthSnapshot& snapshot)
{
    core_->onHealthSample(snapshot);
    lastHealthObservationAt_ = std::chrono::steady_clock::now();
    updateHealthPolling();
    publishConnectionChange();
}

void ClientOrchestrator::pollHealthForTesting()
{
    pollHealth();
}

void ClientOrchestrator::waitForNetworkForTesting()
{
    core_->waitForNetwork();
    updateHealthPolling();
    publishConnectionChange();
}

bool ClientOrchestrator::connectionRequestedForTesting() const noexcept
{
    return connectionRequested_;
}

std::uint64_t ClientOrchestrator::requestGenerationForTesting() const noexcept
{
    return requestGeneration_;
}

void ClientOrchestrator::shutdownForTesting()
{
    drainReleaseObservations();
    resetPrototypeForTesting();
    healthTimer_.stop();
    connectionIntentRetryTimer_.stop();
    networkChangeTimer_.stop();
    networkEventRetryTimer_.stop();
    networkEventPending_ = false;
    pendingCommandTimer_.stop();
    diagnosticsTimer_.stop();
    openVpnLanTimer_.stop();
}

void ClientOrchestrator::processNetworkChangeForTesting()
{
    pollNetworkChanges();
}

QVariantMap ClientOrchestrator::localPollingScheduleForTesting() const
{
    QVariantMap result;
    result.insert(QStringLiteral("dormant"), localPollingDormant());
    for (const auto& entry : {std::pair{"serviceDiscovery", &serviceDiscoveryTimer_},
             {"lanStatus", &openVpnLanTimer_}, {"protectionStatus", &protectionStatusTimer_},
             {"health", &healthTimer_}, {"networkChanges", &networkChangeTimer_},
             {"diagnostics", &diagnosticsTimer_}}) {
        result.insert(QString::fromLatin1(entry.first), entry.second->isActive() ? entry.second->interval() : 0);
    }
    return result;
}

const std::vector<std::string>&
ClientOrchestrator::fakeAgentEventsForTesting() const
{
#if DEVOUR_ENABLE_DEMO_MODE
    return fakeAgent_.events();
#else
    static const std::vector<std::string> NoEvents;
    return NoEvents;
#endif
}

std::vector<failover::Candidate>
ClientOrchestrator::defaultPrototypeCandidates()
{
    // Entries come only from the signed profile issued for the user's key, by
    // whichever operator runs the Client API. A production build therefore
    // starts with no candidates at all. The interactive demo uses neutral
    // placeholders that do not name any real server.
#if DEVOUR_ENABLE_DEMO_MODE
    return {
        {
            .id = "demo-entry-a-wireguard",
            .entryCode = "demo-a",
            .protocol = "WireGuard",
            .priority = 100,
        },
        {
            .id = "demo-entry-b-wireguard",
            .entryCode = "demo-b",
            .protocol = "WireGuard",
            .priority = 90,
        },
    };
#else
    return {};
#endif
}

failover::FailoverPolicy ClientOrchestrator::defaultPrototypePolicy()
{
    return {
        .failureThreshold = 2,
        .connectGrace = 30s,
        .candidateCooldown = 300s,
        .minimumDwell = 0s,
        .maxAutomaticSwitches = 6,
        .switchWindow = 15min,
    };
}

QString ClientOrchestrator::otherVpnName() const
{
    return otherVpnName_;
}

QString ClientOrchestrator::connectionFailure() const
{
    return connectionFailure_;
}

void ClientOrchestrator::setOwnedAdapterIdsSource(
    OwnedAdapterIdsSource source)
{
    ownedAdapterIdsSource_ = std::move(source);
}

#ifdef _WIN32
namespace {

// The classifier's portable constants are the Windows ones.
static_assert(InterfaceTypePpp == IF_TYPE_PPP);
static_assert(InterfaceTypePropVirtual == IF_TYPE_PROP_VIRTUAL);
static_assert(InterfaceTypeTunnel == IF_TYPE_TUNNEL);
static_assert(TunnelType6to4 == TUNNEL_TYPE_6TO4);
static_assert(TunnelTypeIsatap == TUNNEL_TYPE_ISATAP);
static_assert(TunnelTypeTeredo == TUNNEL_TYPE_TEREDO);
static_assert(TunnelTypeIpHttps == TUNNEL_TYPE_IPHTTPS);

} // namespace
#endif

bool ClientOrchestrator::realTunnelAgent() const noexcept
{
    return configuredAgent_ != nullptr &&
        activeAgent_ == configuredAgent_.get();
}

bool ClientOrchestrator::hasForeignVpnConflict() const
{
    return homeActionErrorCode_ == QStringLiteral("other_vpn") ||
        homeActionErrorCode_ == QStringLiteral("foreign_vpn_full_tunnel");
}

bool ClientOrchestrator::refreshForeignVpnConflict()
{
    // The native refusal contains a reason code only. Check for an actual
    // broad takeover without a hypothetical GUI route plan, and keep the
    // native warning generic. The observed adapter may be a different one.
    const bool nativeRefusal = homeActionErrorCode_ == QStringLiteral("foreign_vpn_full_tunnel");
    const auto observed = realTunnelAgent()
        ? foreignVpnCarryingInternet(nativeRefusal) : std::optional{QString{}};
    if (!observed) return hasForeignVpnConflict();
    const bool hadConflict = hasForeignVpnConflict();
    if (observed->isEmpty()) {
        otherVpnName_.clear();
        core_->clearForeignFullTunnelError();
        if (connectionFailure_ == QStringLiteral("foreign_vpn_full_tunnel")) connectionFailure_.clear();
        if (hadConflict) clearHomeActionError();
        return false;
    }
    if (!nativeRefusal && otherVpnName_ != *observed) {
        otherVpnName_ = *observed;
        if (hadConflict) emit homeActionErrorChanged();
    }
    return true;
}

std::optional<QString> ClientOrchestrator::foreignVpnCarryingInternet(const bool useExistingRoutesOnly) const
{
    if (foreignVpnSourceForTesting_) return foreignVpnSourceForTesting_();
#ifdef _WIN32
    if (!ownedAdapterIdsSource_) return {};
    const auto owned = ownedAdapterIdsSource_();
    if (owned.empty()) return {};
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> table(nullptr, &FreeMibTable);
    WindowsForeignVpnRouteSource systemSource;
    const auto* source = windowsForeignVpnRouteSourceForTesting_.get();
    if (!source) {
        PMIB_IPFORWARD_TABLE2 raw = nullptr;
        if (GetIpForwardTable2(AF_UNSPEC, &raw) != NO_ERROR || !raw) return {};
        table.reset(raw);
        systemSource = {{table->Table, table->NumEntries}, GetIfEntry2, GetIpInterfaceEntry};
        source = &systemSource;
    }
    if (source->routes.size() > agent::MaximumWindowsRouteTableEntries) return {};
    struct InterfaceFacts { bool usable{false}; bool foreign{false}; ULONG metric{0U}; QString name; };
    std::map<std::pair<std::uint64_t, ADDRESS_FAMILY>, InterfaceFacts> interfaces;
    std::vector<Ipv4RouteClaim> claims;
    std::vector<Ipv6RouteClaim> claimsV6;
    claims.reserve(source->routes.size());
    for (const auto& route : source->routes) {
        const auto family = route.DestinationPrefix.Prefix.si_family;
        if ((family != AF_INET && family != AF_INET6) || !route.ValidLifetime || route.Loopback) continue;
        const auto id = route.InterfaceLuid.Value;
        auto [found, inserted] = interfaces.try_emplace(std::make_pair(id, family));
        auto& facts = found->second;
        if (inserted) {
            MIB_IF_ROW2 row{}; row.InterfaceLuid = route.InterfaceLuid;
            if (source->getIfEntry(&row) != NO_ERROR) return std::nullopt;
            if (row.OperStatus != IfOperStatusUp) continue;
            std::array<std::uint8_t, 16> guid{};
            static_assert(sizeof(GUID) == guid.size());
            std::memcpy(guid.data(), &row.InterfaceGuid, guid.size());
            // Names are presentation, never proof that a foreign interface is ours.
            if (std::ranges::find(owned, guid) != owned.end()) continue;
            MIB_IPINTERFACE_ROW ip{}; InitializeIpInterfaceEntry(&ip);
            ip.Family = family; ip.InterfaceLuid = route.InterfaceLuid;
            if (source->getIpInterfaceEntry(&ip) != NO_ERROR) return std::nullopt;
            if (!ip.Connected) continue;
            facts.metric = ip.Metric; facts.usable = true;
            const QString alias = QString::fromWCharArray(row.Alias);
            const QString description = QString::fromWCharArray(row.Description);
            facts.name = (alias.isEmpty() ? description : alias).simplified().left(128);
            facts.name.removeIf([](const QChar value) { return !value.isPrint(); });
            facts.foreign = agent::isWindowsForeignVpnInterface(row, owned,
                agent::windowsReadRasConnectionKind(row));
        }
        if (!facts.usable) continue;
        const auto metric = static_cast<std::uint64_t>(route.Metric) + facts.metric;
        if (family == AF_INET) {
            claims.push_back({.network = ntohl(route.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr),
                .prefixLength = route.DestinationPrefix.PrefixLength, .interfaceId = id,
                .metric = metric, .foreignVpn = facts.foreign});
        } else {
            std::array<std::uint8_t, 16U> network{};
            std::memcpy(network.data(), &route.DestinationPrefix.Prefix.Ipv6.sin6_addr, network.size());
            claimsV6.push_back({.network = network, .prefixLength = route.DestinationPrefix.PrefixLength,
                .interfaceId = id, .metric = metric, .foreignVpn = facts.foreign});
        }
    }
    // Compare against the default payload routes Devour will add, rather than
    // mistaking a lower-priority foreign default for a route that wins over
    // the plan. More-specific public prefixes (CorpVpn) still win.
    constexpr auto plannedLuid = (std::numeric_limits<std::uint64_t>::max)();
    const std::array<Ipv4RouteClaim, 2U> planned{
        Ipv4RouteClaim{0U, 1U, plannedLuid, 5U, false},
        Ipv4RouteClaim{0x80000000U, 1U, plannedLuid, 5U, false}};
    const auto proposed = useExistingRoutesOnly
        ? std::span<const Ipv4RouteClaim>{} : std::span<const Ipv4RouteClaim>{planned};
    const auto takeover = fullIpv4ForeignVpn(claims, proposed);
    if (takeover) return interfaces.at({*takeover, AF_INET}).name;
    // The GUI cannot decrypt a candidate's IPv6 plan. Do not invent routes
    // that might not exist; the service separately validates the actual plan.
    const auto takeoverV6 = fullIpv6ForeignVpn(claimsV6);
    if (takeoverV6) return interfaces.at({*takeoverV6, AF_INET6}).name;
#else
    (void)useExistingRoutesOnly;
#endif
    return QString{};
}

failover::ConnectionState ClientOrchestrator::state() const noexcept
{
    return core_->state();
}

const failover::Candidate*
ClientOrchestrator::activeCandidate() const noexcept
{
    return core_->activeCandidate();
}

void ClientOrchestrator::rebuildCore()
{
    std::unique_ptr<failover::IMultiTunnelAgent> adapter;
    failover::IMultiTunnelAgent* agent = testMultiTunnelAgent_;
    if (agent == nullptr) {
        adapter = runtimeTunnelAdapter(*activeAgent_);
        agent = adapter.get();
    }
    auto core = std::make_unique<failover::FailoverController>(
        candidates_,
        policy_,
        *agent,
        testPrototypeClock_ ? *testPrototypeClock_ : clock_);
    installCoreHooks(*core);
    core_ = std::move(core);
    ++diagnosticsCoreEpoch_;
    agentAdapter_ = std::move(adapter);
    if (hasRouteConstraints() &&
        !applyManagedProtocolConstraint()) {
        managedProtocolPin_.clear();
        entryPool_.clear();
        routePreferenceError_ = QStringLiteral("no_eligible_candidate");
        if (exitConstraint_.required && !applyManagedProtocolConstraint())
            core_->setRecoveryCandidateConstraint(std::unordered_set<std::string>{});
    }
    (void)applyStandbyCandidateConstraint();
    refreshDisplayedTrafficSample();
}

bool ClientOrchestrator::hasRouteConstraints() const noexcept
{
    return !poolSourceActive_ && (!managedProtocolPin_.isEmpty() || !entryPool_.empty() ||
        exitConstraint_.active());
}

bool ClientOrchestrator::hasStandbyRouteConstraints() const noexcept
{
    return !poolSourceActive_ && (!entryPool_.empty() || exitConstraint_.active());
}

bool ClientOrchestrator::matchesEntryPreferences(const failover::Candidate& candidate,
    const std::string& protocol, const bool respectEntryPool) const
{
    return (protocol.empty() || publicProtocolCode(candidate.protocol) == protocol) &&
        (!respectEntryPool || entryPool_.empty() || entryPool_.contains(candidate.entryCode));
}

bool ClientOrchestrator::exitAdmits(const failover::Candidate& candidate) const
{
    return (exitConstraint_.entries.empty() || exitConstraint_.entries.contains(candidate.entryCode)) &&
        (!exitConstraint_.required ||
            exitConstraint_.protocols.contains(std::string(publicProtocolCode(candidate.protocol))));
}

bool ClientOrchestrator::forbiddenExitActive() const
{
    const auto* const active = exitConstraint_.required && connectionRequested_ ? activeCandidate() : nullptr;
    return active && !exitAdmits(*active);
}

bool ClientOrchestrator::waitingForRequiredExit() const
{
    return exitConstraint_.required && !activeCandidate() && core_->eligibleCandidateCount() == 0U;
}

bool ClientOrchestrator::exitMatchesRoute(const client::ExitOption& option, const bool required) const
{
    // A cached catalog can be published before the signed plan arrives.
    const auto& plan = clientLifecycle_->connectionCandidates();
    const auto protocol = managedProtocolPin_.toStdString();
    if (required && option.exactProtocols.empty()) return false;
    return plan.empty() || std::ranges::any_of(plan, [&](const auto& candidate) {
        return matchesEntryPreferences(candidate, protocol) &&
            (!required || std::ranges::find(option.exactProtocols, publicProtocolCode(candidate.protocol)) !=
                option.exactProtocols.end()) &&
            (option.entries.empty() ||
                std::ranges::find(option.entries, candidate.entryCode) != option.entries.end());
    });
}

bool ClientOrchestrator::eligibleCandidateIdsForConstraints(
    const QString& publicCatalogCode,
    std::unordered_set<std::string>& candidateIds,
    QString& error, const bool respectEntryPool) const
{
    candidateIds.clear();
    error.clear();
    const QString normalized = publicCatalogCode.trimmed().toLower();
    const std::string requested = normalized.toStdString();
    if (!requested.empty() &&
        !std::ranges::any_of(
            agent::protocolDescriptors(),
            [&requested](const agent::ProtocolDescriptor& descriptor) {
                return descriptor.publicCatalogCode == requested;
            })) {
        error = QStringLiteral("invalid_protocol");
        return false;
    }
    for (const failover::Candidate& candidate : candidates_) {
        if (!matchesEntryPreferences(candidate, requested, respectEntryPool)) continue;
        if (!exitAdmits(candidate)) continue;
        candidateIds.emplace(candidate.id);
    }
    if (candidateIds.empty()) {
        error = QStringLiteral("no_eligible_candidate");
        return false;
    }
    return true;
}

std::unordered_set<std::string> ClientOrchestrator::candidateIdsForExitRecovery() const
{
    std::unordered_set<std::string> candidateIds;
    if (connectionRequested_) {
        // A catalog refresh can invalidate the preferred entry pool.
        // Recovery still requires an entry that reaches the exit and uses the pinned protocol.
        QString error;
        (void)eligibleCandidateIdsForConstraints(managedProtocolPin_, candidateIds, error, false);
    }
    return candidateIds;
}

bool ClientOrchestrator::standbyCandidateIdsForConstraints(
    std::unordered_set<std::string>& candidateIds,
    QString& emptyReason) const
{
    candidateIds.clear();
    emptyReason.clear();
    for (const failover::Candidate& candidate : candidates_) {
        if (!entryPool_.empty() &&
            !entryPool_.contains(candidate.entryCode)) {
            continue;
        }
        if (!exitAdmits(candidate)) continue;
        candidateIds.emplace(candidate.id);
    }
    if (candidateIds.empty()) {
        if (!entryPool_.empty()) {
            emptyReason = QStringLiteral("user_pool");
        } else if (exitConstraint_.active()) {
            emptyReason = QStringLiteral("exit_no_eligible");
        } else {
            emptyReason = QStringLiteral("no_eligible_candidate");
        }
        return false;
    }
    return true;
}

bool ClientOrchestrator::applyManagedProtocolConstraint()
{
    if (!hasRouteConstraints()) {
        return core_->clearEligibleCandidateIds();
    }
    std::unordered_set<std::string> candidateIds;
    QString error;
    if (!eligibleCandidateIdsForConstraints(
            managedProtocolPin_, candidateIds, error)) {
        return false;
    }
    return core_->setEligibleCandidateIds(std::move(candidateIds));
}

bool ClientOrchestrator::applyStandbyCandidateConstraint()
{
    if (!hasStandbyRouteConstraints()) {
        standbyConstraintReason_.clear();
        return core_->clearStandbyEligibleCandidateIds();
    }
    std::unordered_set<std::string> candidateIds;
    QString emptyReason;
    const bool hasEligible =
        standbyCandidateIdsForConstraints(candidateIds, emptyReason);
    standbyConstraintReason_ = emptyReason;
    const bool applied =
        core_->setStandbyEligibleCandidateIds(std::move(candidateIds));
    return applied && hasEligible;
}

bool ClientOrchestrator::configureMobileServiceFailover()
{
#if defined(__ANDROID__)
    auto* mobile = dynamic_cast<agent::mobile::IMobileVpnSessionControl*>(configuredAgent_.get());
    if (mobile == nullptr) return true;
    std::unordered_set<std::string> eligible;
    QString error;
    // Without the required exit the service gets no path of its own and the
    // request waits, exactly as on desktop.
    if (!eligibleCandidateIdsForConstraints(managedProtocolPin_, eligible, error) && !exitConstraint_.required) return false;
    std::vector<failover::Candidate> plan;
    for (const auto& candidate : candidates_) {
        if (eligible.contains(candidate.id)) plan.push_back(candidate);
    }
    const bool restricted = agent::mobile::IMobileVpnSessionControl::serviceFailoverRestricted(
        !entryPool_.empty(), plan.size(), candidates_.size());
    mobile->setServiceFailoverCandidates(std::move(plan), restricted);
#endif
    return true;
}

agent::mobile::MobileVpnStandbyObservation ClientOrchestrator::mobileServiceStandby() const
{
#if defined(__ANDROID__)
    const auto* mobile = dynamic_cast<const agent::mobile::IMobileVpnSessionControl*>(configuredAgent_.get());
    if (!mobile || agentCallInFlight() || poolSourceActive_ || stopping() || !connectionRequested_) return {};
    std::unordered_set<std::string> eligible;
    QString error;
    if (!eligibleCandidateIdsForConstraints(managedProtocolPin_, eligible, error)) return {};
    std::vector<failover::Candidate> signedEligible;
    for (const auto& candidate : candidates_)
        if (eligible.contains(candidate.id)) signedEligible.push_back(candidate);
    return mobile->serviceStandby(signedEligible);
#else
    return {};
#endif
}

bool ClientOrchestrator::adoptMobileServiceSession()
{
#if defined(__ANDROID__)
    if (!mobileServiceAdoptionAllowed_ || stopping() || applicationResetBusy_ ||
        pendingCommand_ == PendingCommand::Stop || clientPolicyRestricted()) return false;
    auto* mobile = dynamic_cast<agent::mobile::IMobileVpnSessionControl*>(configuredAgent_.get());
    if (mobile == nullptr) return false;
    const auto candidate = runAgentCall([&] { return mobile->serviceOwnedCandidate(candidates_); });
    if (reconcileMobileServiceUserStop() || !candidate) return false;
    // Both the native bridge and core match the accepted signed candidate;
    // updating this observation never connects, activates or destroys it.
    if (!core_->refreshServiceOwnedSession(candidate->id, mobile->serviceSessionStarting())) return false;
    connectionRequested_ = true;
    serviceConnectionActive_ = true;
    homeConnectionActionPending_ = false;
    return true;
#else
    return false;
#endif
}

bool ClientOrchestrator::reconcileMobileServiceUserStop()
{
#if defined(__ANDROID__)
    const auto* mobile = dynamic_cast<const agent::mobile::IMobileVpnSessionControl*>(configuredAgent_.get());
    if (!mobile || !mobile->serviceUserStopped()) return false;
    if (connectionRequested_ || core_->activeCandidate() || core_->automaticRecoveryPending()) {
        if (!core_->adoptServiceOwnedCleanup(false, false)) core_->retireAutomaticRecovery();
        connectionRequested_ = false;
        serviceConnectionActive_ = false;
        serviceRecoveryRequest_.reset();
        ++requestGeneration_;
        homeConnectionActionPending_ = false;
        clientLifecycle_->setConnectionProofPending(false);
        updateHealthPolling();
        publishConnectionChange();
    }
    return true;
#else
    return false;
#endif
}

[[nodiscard]] static std::unordered_set<std::string> exitEntriesForPlan(
    const std::optional<client::DeviceExits>& exits, const std::vector<failover::Candidate>& plan)
{
    if (!exits || !exits->available) return {};
    const auto option = std::ranges::find(exits->options, exits->current, &client::ExitOption::code);
    if (option == exits->options.end() || option->entries.empty()) return {};
    if (!plan.empty() && std::ranges::all_of(plan, [&option](const auto& candidate) {
            return std::ranges::find(option->entries, candidate.entryCode) != option->entries.end();
        })) return {};
    return {option->entries.begin(), option->entries.end()};
}

ClientOrchestrator::ExitConstraint ClientOrchestrator::currentExitConstraint() const
{
    if (const auto requirement = clientLifecycle_->exitRequirement()) {
        return {.entries = {requirement->entries.begin(), requirement->entries.end()}, .required = true,
            .protocols = {requirement->protocols.begin(), requirement->protocols.end()}};
    }
    return {.entries = exitEntriesForPlan(clientLifecycle_->exits(), candidates_)};
}

void ClientOrchestrator::handleClientLifecycleChange()
{
    if (backgroundWorkSuspended_) return;
    updateProtectionContext();
    // Replacing the controller while one of its calls is still running would
    // destroy it underneath that call.
    if (reentryBlocked()) {
        if (!lifecycleChangeTimer_.isActive()) lifecycleChangeTimer_.start();
        return;
    }
    updateConfiguredProfile();
    // A Stop queued while the old binding was torn down is applied now,
    // through the replacement that took over its protection, before anything
    // else could reconnect.
    (void)applyQueuedStop();
    updateExitConstraint();
    emit routeDataChanged();
    // Signal observers may call start/retry synchronously. Publish only after
    // the old profile has been retired or the new binding has been installed.
    emit clientLifecycleChanged();
    emit connectionChanged();
}

void ClientOrchestrator::updateConfiguredProfile()
{
    if (applicationResetBusy_ || poolSourceActive_ || poolConnectionPending()) return;
    if (!vpnAgentFactory_) {
        return;
    }
    const bool authorityRefused = clientLifecycle_->state() == QStringLiteral("revoked") ||
        clientLifecycle_->error() == QStringLiteral("revoked");
    if (authorityRefused && runtimeIntent_) (void)revokeRuntimeIntent(client_runtime::RuntimeOperationKind::AdministratorStop);
    if (authorityRefused && connectionRequested_ && (!desktopConnectionIntentEnabled_ || runtimeIntent_)) {
        connectionRequested_ = false;
        ++requestGeneration_;
    }
    if (authorityRefused || !clientLifecycle_->profileReady() ||
        !clientLifecycle_->connectionProfile().has_value() ||
        clientLifecycle_->connectionCandidates().empty() ||
        !clientLifecycle_->connectionPolicy().has_value()) {
        if (configuredProfile_.has_value()) {
            retireConfiguredProfile(authorityRefused);
            updateHealthPolling();
            publishConnectionChange();
        }
        return;
    }
    // A copy: the teardown below runs the event loop, and the lifecycle may
    // drop or replace its profile meanwhile.
    const auto profile = *clientLifecycle_->connectionProfile();
    const auto localNetworkRoutesRevision=clientLifecycle_->localNetworkRoutesRevision();
    const bool localNetworkRoutesChanged=configuredLocalNetworkRoutesRevision_ != localNetworkRoutesRevision;
    if (!localNetworkRoutesChanged && configuredProfile_ == clientLifecycle_->connectionProfile() &&
        samePlan(candidates_, clientLifecycle_->connectionCandidates(),
                 policy_, *clientLifecycle_->connectionPolicy())) {
        return;
    }

    const bool sameRoute = !localNetworkRoutesChanged && configuredProfile_ &&
        configuredProfile_->profileId == profile.profileId && configuredProfile_->deviceId == profile.deviceId &&
        configuredExitRegion_ == clientLifecycle_->connectionExitRegion();
    auto* session = dynamic_cast<agent::ILocalAgentSessionControl*>(configuredAgent_.get());
    if (sameRoute && core_->activeCandidate() && session && session->advanceProfile(profile)) {
        candidates_ = clientLifecycle_->connectionCandidates();
        policy_ = *clientLifecycle_->connectionPolicy();
        configuredProfile_ = profile;
        connectionValidityRenewalProfile_.reset();
        exitConstraint_ = currentExitConstraint();
        exitConstraintPending_ = false;
        std::optional<std::unordered_set<std::string>> eligible;
        std::optional<std::unordered_set<std::string>> standbyEligible;
        QString constraintError;
        if (hasRouteConstraints() &&
            !eligibleCandidateIdsForConstraints(managedProtocolPin_, eligible.emplace(), constraintError)) {
            routePreferenceError_ = constraintError;
            if (connectionRequested_) {
                eligible = candidateIdsForExitRecovery();
                exitConstraintPending_ = true;
            } else if (!exitConstraint_.active()) eligible.reset();
        }
        if (hasStandbyRouteConstraints())
            (void)standbyCandidateIdsForConstraints(standbyEligible.emplace(), standbyConstraintReason_);
        if (eligible) session->retireExcludedPendingConnect(*eligible);
        core_->refreshConnectedPlan(candidates_, policy_, profile.manifestVersion,
            std::move(eligible), std::move(standbyEligible));
        return;
    }

    // Other backends may defer a signed refresh while the published active
    // candidates. The current session owns its already-validated lease. Keep
    // that unchanged healthy path until Stop/failure; a removed candidate,
    // device/profile replacement or exit change still replaces immediately.
    const bool keepActive = !localNetworkRoutesChanged && configuredProfile_ &&
        configuredProfile_->profileId == profile.profileId &&
        configuredProfile_->deviceId == profile.deviceId &&
        configuredExitRegion_ == clientLifecycle_->connectionExitRegion() &&
        core_->activeCandidateStillPublished(clientLifecycle_->connectionCandidates());
    if (keepActive) return;

    // Publication means the privileged agent has accepted the replacement.
    // The old selection must no longer reconnect, including when constructing
    // the new client binding fails. Keep only the user's intent for the
    // accepted replacement. An in-app reconnect retains its owned guard.
    auto previousProfile = configuredProfile_;
    retireConfiguredProfile();
    if (!clientLifecycle_->profileReady() || clientLifecycle_->connectionProfile() != profile ||
        clientLifecycle_->connectionCandidates().empty() || !clientLifecycle_->connectionPolicy()) {
        // This replacement was itself revoked or replaced during the teardown.
        // Decide again from the current state, still knowing the old binding:
        // a revocation has to release what it left behind.
        configuredProfile_ = std::move(previousProfile);
        updateHealthPolling();
        publishConnectionChange();
        if (!lifecycleChangeTimer_.isActive()) lifecycleChangeTimer_.start();
        return;
    }
    // What the old binding still holds in the service - its tunnel is gone,
    // its block is not - passes to the replacement whatever the user asked
    // meanwhile. A Stop queued during the old teardown has already cleared
    // connectionRequested_; it must still reach the service as a release
    // through the new binding, not land on one that believes it holds
    // nothing and leave the block on behind a "Disconnected" display.
    const bool retainedProtection =
        configuredAgent_ != nullptr && agentAdapter_->isKillSwitchEnabled();
    networkChangeTimer_.start();
    try {
        auto configured = vpnAgentFactory_(profile);
        if (!failoverPersistenceRuntime_ && failoverPersistenceFactory_) {
            failoverPersistenceRuntime_ = failoverPersistenceFactory_();
            installNetworkEventCallback();
        }
        if (!configured || !failoverPersistenceRuntime_ ||
            !failoverPersistenceRuntime_->valid() ||
            !failoverPersistenceRuntime_->networkChangeMonitor->healthy()) {
            updateHealthPolling();
            publishConnectionChange();
            return;
        }
        auto candidates =
            clientLifecycle_->connectionCandidates();
        const auto policy =
            *clientLifecycle_->connectionPolicy();
        if (retainedProtection && !runtimeIntent_) {
            configured->enableKillSwitch();
        }
        auto adapter = runtimeTunnelAdapter(*configured);
        auto core = std::make_unique<failover::FailoverController>(
            candidates, policy, *adapter, clock_);
        installCoreHooks(*core);
        if (protectedReconnectPending_) core->retainProtectionForReconnect();
        if (connectionRequested_) {
            core->inheritRecoveryHistory(*core_);
            core->waitForNetwork();
        } else {
            core->adoptRetainedProtection();
        }

        // Construct before replacing the live ownership chain. References in
        // each controller always outlive that controller, even on exceptions.
        core_ = std::move(core);
    ++diagnosticsCoreEpoch_;
        agentAdapter_ = std::move(adapter);
        configuredAgent_ = std::move(configured);
        activeAgent_ = configuredAgent_.get();
        candidates_ = std::move(candidates);
        policy_ = policy;
        configuredProfile_ = profile;
        if (connectionValidityRenewalProfile_ && *connectionValidityRenewalProfile_ != profile)
            connectionValidityRenewalProfile_.reset();
        retainedOperatorServers_.clear();
        configuredExitRegion_ = clientLifecycle_->connectionExitRegion();
        configuredLocalNetworkRoutesRevision_ = localNetworkRoutesRevision;
        exitConstraint_ = currentExitConstraint();
        exitConstraintPending_ = false;
        // A replacement plan may drop entries the user had selected. Keep only
        // codes the new signed plan still offers; none left means automatic.
        std::erase_if(entryPool_, [this](const std::string& code) {
            return std::ranges::none_of(candidates_, [&code](const auto& candidate) {
                return candidate.entryCode == code;
            });
        });
        rememberDesktopConnectionIntent();
        if (failoverPersistenceRuntime_->
                controllerLease->tryAcquire() !=
            failover::FailoverControllerLeaseStatus::Acquired) {
            updateHealthPolling();
            publishConnectionChange();
            return;
        }
        const auto scope =
            failoverPersistenceRuntime_->
                networkScopeProvider->currentScope();
        // Started without a network: its arrival must refresh the catalog.
        if (scope.status != failover::NetworkScopeStatus::Available) {
            catalogNetworkScope_ = std::string{};
        }
        if (scope.status ==
                failover::NetworkScopeStatus::Available &&
            activatePersistentCore(scope.scopeId)) {
            setAwaitingConfiguredAgent(false);
        }
        updateHealthPolling();
        publishConnectionChange();
    } catch (...) {
        // The configured build must remain fail closed if runtime/profile
        // composition cannot be constructed.
        updateHealthPolling();
        publishConnectionChange();
    }
}

void ClientOrchestrator::retireConfiguredProfile(const bool releaseProtection)
{
    if (openVpnLanStatus_.connected) {
        // A new managed binding is a new parent even if its protocol remains
        // unchanged. Never carry an old LAN "connected" display over a rebind.
        openVpnLanStatusKnown_ = false;
        QTimer::singleShot(0, this, &ClientOrchestrator::refreshOpenVpnLanStatus);
    }
    setAwaitingConfiguredAgent(true);
    configuredPersistentCore_ = false;
    configuredProfile_.reset();
    networkMonitorOutageReported_ = false;
    networkMonitorHealthySince_.reset();
    networkChangeTimer_.stop();
    // Retirement is final for this binding, unlike transient underlay loss:
    // cancel its queued/background retries so a revoked or superseded profile
    // can never reconnect through the abandoned controller.
    if (configuredAgent_) {
        if (!releaseProtection && (connectionRequested_ || protectedReconnectPending_))
            (void)runRuntimeConnectionWork([&] { core_->disconnectProtected(); });
        else (void)runRuntimeConnectionWork([&] { core_->disconnect(); });
    }
}

bool ClientOrchestrator::activatePersistentCore(
    const std::string& networkScopeId)
{
    if (configuredAgent_ == nullptr ||
        !configuredProfile_.has_value() ||
        failoverPersistenceRuntime_ == nullptr ||
        !failoverPersistenceRuntime_->valid() ||
        !failover::isValidNetworkScopeId(networkScopeId)) {
        return false;
    }
    // The startup catalog bootstrap already covers the scope we start on.
    if (!catalogNetworkScope_.has_value()) catalogNetworkScope_ = networkScopeId;

    const auto& profile = *configuredProfile_;
    if (!poolSourceActive_ && !managedProtocolPin_.isEmpty() &&
        !std::ranges::any_of(candidates_, [this](const auto& candidate) {
            return publicProtocolCode(candidate.protocol) ==
                managedProtocolPin_.toStdString();
        })) {
        managedProtocolPin_.clear();
        routePreferenceError_.clear();
    }
    auto adapter = runtimeTunnelAdapter(*configuredAgent_);
    auto core = std::make_unique<failover::FailoverController>(
        candidates_,
        policy_,
        *adapter,
        clock_,
        failover::FailoverStateContext{
            .profileId = profile.profileId,
            .deviceId = profile.deviceId,
            .manifestVersion = profile.manifestVersion,
            .networkScopeId = networkScopeId,
        },
        *failoverPersistenceRuntime_->stateStore,
        *failoverPersistenceRuntime_->sessionTimeSource);
    installCoreHooks(*core);
    if (connectionRequested_) core->inheritRecoveryHistory(*core_);
    activeAgent_ = configuredAgent_.get();
    core_ = std::move(core);
    ++diagnosticsCoreEpoch_;
    agentAdapter_ = std::move(adapter);
    // Constraints first: they can only be set while Disconnected.
    bool constrained =
        !hasRouteConstraints() || applyManagedProtocolConstraint();
    if (!constrained && (connectionRequested_ || exitConstraint_.active())) {
        routePreferenceError_ = QStringLiteral("no_eligible_candidate");
        core_->setRecoveryCandidateConstraint(candidateIdsForExitRecovery());
        exitConstraintPending_ = connectionRequested_;
        constrained = true;
    }
    (void)applyStandbyCandidateConstraint();
    // Protection the agent still holds stays visible and releasable here
    // too (see updateConfiguredProfile).
    core_->adoptRetainedProtection();
    if (protectedReconnectPending_) core_->retainProtectionForReconnect();
    if (!constrained) {
        routePreferenceError_ = QStringLiteral("no_eligible_candidate");
        return false;
    }
    configuredPersistentCore_ = true;
    if (adoptMobileServiceSession()) {
        (void)runRuntimeConnectionWork([&] { core_->pollHealth(); });
    } else if (connectionRequested_ && !poolConnectRequested_ && !desktopIntentNeedsAuthority_ &&
        !requestedPoolKeyNeedsStaging() &&
        (!sessionControlClientFactory_ || initialServiceDiscoveryFinished_) && (!runtimeIntent_ || runtimeIntentCurrent())) {
        if (!configureMobileServiceFailover()) return false;
        (void)runRuntimeConnectionWork([&] { core_->resumeAutomaticRecovery(); });
        (void)runRuntimeConnectionWork([&] { core_->pollHealth(); });
    }
    return true;
}

void ClientOrchestrator::pollNetworkChanges()
{
    if (backgroundWorkSuspended_ || applicationResetBusy_ || !mobileApplicationActive_) return;
#if defined(__linux__) && !defined(__ANDROID__)
    if (reconcileExternalLinuxDesktopStop()) return;
#endif
    if (ownLocalNetworkRouteBarrier()) return;
    if (reentryBlocked()) {
        // The running timer asks again on its next tick; only a stopped one
        // needs a reminder.
        if (!networkChangeTimer_.isActive()) {
            QTimer::singleShot(300, this, &ClientOrchestrator::pollNetworkChanges);
        }
        return;
    }
    if (!configuredProfile_.has_value()) {
        if (clientLifecycle_->profileReady()) {
            handleClientLifecycleChange();
        } else {
            networkChangeTimer_.stop();
        }
        return;
    }
    // A Stop from the notification leaves nothing to recover, but the core and
    // the network scope below still have to be ready for the next Connect.
    const bool mobileOwned = adoptMobileServiceSession();
    if (mobileOwned) {
        // The independent VpnService owns its underlay and cold recovery.
        // UI-side network notifications cannot tear down that owner's TUN.
        updateHealthPolling();
    }
    // An attempt in progress brings our own adapter up and down, and that is
    // all a network event raised meanwhile usually reports. Leave the events
    // pending and judge the network once the attempt has settled, so it
    // neither tears the attempt down nor restarts the request.
    if (configuredPersistentCore_ && busy()) {
        networkMonitorHealthySince_.reset();
        return;
    }

    const bool monitorHealthy = failoverPersistenceRuntime_ && failoverPersistenceRuntime_->valid() &&
        failoverPersistenceRuntime_->networkChangeMonitor->healthy();
    const bool leaseAcquired = monitorHealthy &&
        failoverPersistenceRuntime_->controllerLease->tryAcquire() == failover::FailoverControllerLeaseStatus::Acquired;
    if (!leaseAcquired) {
        networkMonitorHealthySince_.reset();
        if (!monitorHealthy) catalogNetworkScope_ = std::string{};
        if (configuredPersistentCore_ && !mobileOwned && !networkMonitorOutageReported_) {
            if (reconcileServiceReleaseBeforeRecovery()) return;
            // Report one loss per outage. The core owns its recovery
            // backoff and continues testing reachability even if the
            // notification subscription never comes back.
            networkMonitorOutageReported_ = true;
            core_->onNetworkUnavailable();
            updateHealthPolling();
            publishConnectionChange();
        }
        return;
    }

    if (networkMonitorOutageReported_) {
        // Rearm only after healthy polling spans the initial reconnect
        // backoff. A brief registration or lease recovery is still part of
        // the same outage, regardless of the native connection result.
        const auto now = clock_.now();
        if (!networkMonitorHealthySince_) networkMonitorHealthySince_ = now;
        if (now - *networkMonitorHealthySince_ >= 3s) {
            networkMonitorOutageReported_ = false;
            networkMonitorHealthySince_.reset();
        }
    }

    const auto events =
        failoverPersistenceRuntime_->
            networkChangeMonitor->consumeEvents();
    // Removing the externally stopped adapter can raise the first callback
    // before health/status polling. Fence that old GUI request before split
    // refresh, native network teardown or an automatic underlay reconnect.
    if (!mobileOwned && (events.networkChanged || events.resumed || events.suspended) &&
        reconcileServiceReleaseBeforeRecovery()) return;
    // An Online sample describes the old underlay. It cannot suppress a
    // changed scope: the core decides whether the new scope requires a rebind.
    if (configuredPersistentCore_ && !mobileOwned && events.suspended && !events.resumed) {
        core_->onNetworkUnavailable();
    }

    const bool shouldRecompute =
        !configuredPersistentCore_ ||
        events.networkChanged ||
        events.resumed;
    const bool shouldRefreshCatalog =
        events.networkChanged || events.resumed;
    if (shouldRefreshCatalog) refreshSplitTunnelPolicy();
    if (shouldRefreshCatalog && configuredPersistentCore_ && realTunnelAgent() &&
        (connectionRequested_ || hasForeignVpnConflict())) {
        if (refreshForeignVpnConflict() && connectionRequested_) {
            (void)runRuntimeConnectionWork([&] { core_->onForeignVpnDetected(); });
            homeConnectionActionPending_ = false;
            if (!hasForeignVpnConflict()) setHomeActionError(QStringLiteral("other_vpn"));
            updateHealthPolling();
            publishConnectionChange();
            return;
        }
    }
    if (!shouldRecompute) {
        if (events.suspended) {
            updateHealthPolling();
            publishConnectionChange();
        }
        return;
    }

    try {
        const auto scope =
            failoverPersistenceRuntime_->
                networkScopeProvider->currentScope();
        if (scope.status ==
                failover::NetworkScopeStatus::Available) {
            retryClientLifecycleInitialization();
            // Split admission/refresh can pump the UI loop. Stop may have
            // completed after the observation taken before that refresh.
            if (!mobileOwned && reconcileServiceReleaseBeforeRecovery()) return;
            if (!configuredPersistentCore_) {
                if (activatePersistentCore(scope.scopeId)) {
                    setAwaitingConfiguredAgent(false);
                    if (poolSourceActive_ && poolConnectRequested_) {
                        poolConnectRequested_ = false;
                        // Resume the original click through all normal Start
                        // checks, including another VPN taking the underlay.
                        startConnection(false);
                    }
                }
            } else if (!mobileOwned) {
                core_->onNetworkChanged(scope.scopeId);
            }
            // Windows raises route, address and connectivity notifications far
            // more often than the underlay moves, and the monitor adds a 5 s
            // recheck when an optional subscription is missing. Each one used
            // to cost a catalog + exits + metadata round trip: a server request
            // every few seconds on an idle PC. Only a new scope or a resume can
            // change what the server answers; the regular schedule covers the rest.
            const bool scopeMoved = catalogNetworkScope_.has_value() &&
                *catalogNetworkScope_ != scope.scopeId;
            catalogNetworkScope_ = scope.scopeId;
            if (!poolSourceActive_ && shouldRefreshCatalog && (scopeMoved || events.resumed)) {
                clientLifecycle_->
                    refreshCatalogAfterNetworkEvent();
            }
        } else {
            catalogNetworkScope_ = std::string{};
            if (configuredPersistentCore_ && !mobileOwned) {
                if (reconcileServiceReleaseBeforeRecovery()) return;
                core_->onNetworkUnavailable();
            }
        }
    } catch (...) {
        if (configuredPersistentCore_ && !mobileOwned) {
            if (reconcileServiceReleaseBeforeRecovery()) return;
            core_->onNetworkUnavailable();
        }
    }
    if (applyQueuedStop()) {
        return;
    }
    updateHealthPolling();
    publishConnectionChange();
}

void ClientOrchestrator::pollHealth()
{
    if (backgroundWorkSuspended_ || !mobileApplicationActive_ || stopping() || desktopOwnerStopPending_) return;
#if defined(__linux__) && !defined(__ANDROID__)
    if (reconcileExternalLinuxDesktopStop()) return;
#endif
    if (ownLocalNetworkRouteBarrier() && !core_->automaticRecoveryPending()) return;
    // The next tick asks again; a sample taken under a running call would
    // re-enter the controller.
    if (reentryBlocked()) {
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    if (realTunnelAgent() && (online() || hasForeignVpnConflict()) && now >= nextForeignVpnCheck_) {
        nextForeignVpnCheck_ = now + std::chrono::seconds(5);
        if (refreshForeignVpnConflict() && online()) {
            (void)runRuntimeConnectionWork([&] { core_->onForeignVpnDetected(); });
            homeConnectionActionPending_ = false;
            if (!hasForeignVpnConflict()) setHomeActionError(QStringLiteral("other_vpn"));
            updateHealthPolling(); publishConnectionChange();
            return;
        }
    }
    // Apply a deferred signed refresh before retrying a failed old binding.
    // A healthy active path is retained by updateConfiguredProfile().
    if (!poolSourceActive_ && !poolConnectionPending() && !core_->activeCandidate() && configuredProfile_ &&
        configuredProfile_ != clientLifecycle_->connectionProfile()) {
        updateConfiguredProfile();
    }
    (void)adoptMobileServiceSession();
    if (reconcileMobileServiceUserStop()) return;
    // installCoreHooks reconciles an external Stop after this read completes
    // and before the core may act on its current unhealthy/unknown sample.
    (void)runRuntimeConnectionWork([&] { core_->pollHealth(); });
    lastHealthObservationAt_ = std::chrono::steady_clock::now();
    reconcileServiceRecoveryObservation();
    // A cancel clicked while the sample (or a switch it caused) ran is
    // applied now, not on the next timer tick.
    if (applyQueuedStop()) {
        return;
    }
    updateHealthPolling();
    publishConnectionChange();
}

void ClientOrchestrator::beginServiceRecovery() noexcept
{
    serviceRecoveryRequest_ = requestGeneration_;
    serviceRecoveryStartedAt_ = std::chrono::steady_clock::now();
    serviceRecoveryAgent_ = configuredAgent_.get();
    const auto* control = dynamic_cast<const agent::ILocalAgentSessionControl*>(configuredAgent_.get());
    serviceRecoveryAcceptedConnect_ = control ? control->acceptedConnectSequence() : 0U;
}

bool ClientOrchestrator::serviceRecoveryPending() const noexcept
{
    if (!serviceRecoveryRequest_ || *serviceRecoveryRequest_ != requestGeneration_ ||
        serviceRecoveryAgent_ != configuredAgent_.get()) return false;
    const auto* control = dynamic_cast<const agent::ILocalAgentSessionControl*>(configuredAgent_.get());
    // A fallback Connect can be accepted inside the same intent and even for
    // the same selection. Its native attempt owns a new health budget. Reads
    // adopting the restored service session never advance this lifetime.
    return !control || control->acceptedConnectSequence() == serviceRecoveryAcceptedConnect_;
}

void ClientOrchestrator::reconcileServiceRecoveryObservation()
{
    if (!configuredAgent_ || !sessionControlClientFactory_ || !connectionRequested_ ||
        stopping() || pendingCommand_ == PendingCommand::Stop) return;
    const auto& sample = core_->lastHealthSample();
    const bool unavailable = sample.errorCode == "service_unavailable" ||
        sample.errorCode == "service_unavailable_timeout";
    if (!unavailable) {
        if (serviceRecoveryPending() && sample.isOnline()) {
            serviceRecoveryRequest_.reset();
            if (homeActionErrorCode_ == QStringLiteral("service_unavailable")) clearHomeActionError();
        }
        return;
    }
    const bool firstUnavailable = !serviceRecoveryPending();
    // The service is running, only too slow to answer. Discovery would add
    // questions to its queue and present their delay as a lost connection.
    // The next health poll asks again; a missing service still recovers here.
    if (firstUnavailable && sample.serviceBusy) return;
    if (firstUnavailable) beginServiceRecovery();
    serviceSessionPresent_ = true;
    serviceConnectionActive_ = false;
    // A transient health-channel failure needs fresh authenticated native
    // proof promptly, including just before a finite CLI hold ends. The
    // existing periodic discovery remains the bounded retry after this read.
    if (firstUnavailable) QTimer::singleShot(0, this, &ClientOrchestrator::refreshServiceSession);
    if (sample.errorCode == "service_unavailable_timeout") {
        // The grace bounds the spinner, not the service's durable intent.
        // This adoption only retires GUI handles. It sends no Stop, release,
        // Connect or other mutation while SCM restarts the agent.
        (void)core_->adoptServiceOwnedCleanup(false, false);
        serviceSessionUnadopted_ = true;
        homeConnectionActionPending_ = false;
        setHomeActionError(QStringLiteral("service_unavailable"));
    }
}

void ClientOrchestrator::updateHealthPolling()
{
    const auto recoveryRemaining = core_->automaticRecoveryRemaining();
    if (backgroundWorkSuspended_) return;
    updateConnectionIntentRetry();
    updateLocalPolling();
    const auto current = state();
    // A successful Connect can precede the first native readiness sample.
    // Observe that pending request promptly, then restore the ordinary
    // Online cadence once it has its first positive proof.
    const bool awaitingFirstReadiness = connectionRequested_ &&
        (current == failover::ConnectionState::Selecting || current == failover::ConnectionState::Connecting);
    const int interval = recoveryRemaining
        ? static_cast<int>(std::clamp(*recoveryRemaining,
            std::chrono::milliseconds(1), std::chrono::milliseconds(1000)).count())
        : awaitingFirstReadiness ? 200 : core_->confirmedEgressRecoveryPending() ? 250 : 1000;
    if (healthTimer_.interval() != interval) healthTimer_.setInterval(interval);
    const bool shouldPoll = (!ownLocalNetworkRouteBarrier() || core_->automaticRecoveryPending()) &&
        !localPollingDormant() && !protectionBlocksConnectionWork() && (
        current == failover::ConnectionState::Connecting ||
        current == failover::ConnectionState::Online ||
        current == failover::ConnectionState::Degraded ||
        hasForeignVpnConflict() ||
        core_->automaticRecoveryPending());
    if (shouldPoll && !healthTimer_.isActive()) {
        healthTimer_.start();
    } else if (!shouldPoll && healthTimer_.isActive()) {
        healthTimer_.stop();
    }
}

void ClientOrchestrator::updateConnectionIntentRetry()
{
    if ((!ProtectionAuthorityRequiredForAdoption && !desktopConnectionIntentEnabled_) || runtimeIntent_ || backgroundWorkSuspended_ ||
        (!sessionControlClientFactory_ && requestedPoolKey_.isEmpty())) return;
    const bool needsHandoff = desktopOwnerStopPending_ || (!serviceReconnectPending_ &&
        (desktopConnectionIntentToRestore_.has_value() ||
        (connectionRequested_ && !core_->activeCandidate() && !core_->automaticRecoveryPending() &&
            !poolConnectionPending() && ownLocalNetworkRestageKey_.isEmpty())));
    if (needsHandoff) {
        if (!connectionIntentRetryTimer_.isActive()) connectionIntentRetryTimer_.start();
    } else connectionIntentRetryTimer_.stop();
}

void ClientOrchestrator::retryConnectionIntent()
{
    if (backgroundWorkSuspended_ || (applicationResetBusy_ && !desktopOwnerStopPending_)) return;
#if defined(__linux__) && !defined(__ANDROID__)
    if (reconcileExternalLinuxDesktopStop()) return;
#endif
    if (stopping() || pendingCommand_ == PendingCommand::Stop) {
        updateConnectionIntentRetry();
        return;
    }
    if (desktopOwnerStopPending_) {
        refreshPendingDesktopOwnerStop();
    } else if (desktopConnectionIntentToRestore_) {
#if defined(__linux__) && !defined(__ANDROID__)
        if (linuxDesktopRestageProfile_ && !lifecycleBootstrapFinished_) {
            if (!clientLifecycle_->busy()) clientLifecycle_->start();
            updateConnectionIntentRetry();
            return;
        }
#endif
        refreshServiceSession();
    } else if (connectionRequested_ && !reentryBlocked() && !poolConnectionPending() &&
        !core_->activeCandidate() && !core_->automaticRecoveryPending() &&
        !pendingProtectedReconnectRequest_ && ownLocalNetworkRestageKey_.isEmpty()) {
        if (serviceRecoveryPending()) {
            // Give SCM time to recover the authenticated service. A live
            // status can hand the request to a new core attempt below.
            refreshServiceSession();
        } else if (requestedPoolKeyNeedsStaging()) {
            if (!keyPool_ || keyPool_->busy()) {
                updateConnectionIntentRetry();
                return;
            }
            const auto key = requestedPoolKey_;
            const auto stillRequested = [&] {
                return connectionRequested_ && requestedPoolKey_ == key &&
                    pendingCommand_ != PendingCommand::Stop && !stopping() && !poolConnectionPending();
            };
            if (desktopIntentNeedsAuthority_) {
                if (!captureInitialProtectionBaseline() || !stillRequested()) {
                    updateConnectionIntentRetry();
                    return;
                }
                desktopIntentNeedsAuthority_ = false;
                rememberDesktopConnectionIntent();
            }
            if (!poolSourceActive_) retainedOperatorServers_ = operatorServerPresentation();
            if (!clientLifecycle_->setLocalSourceActive(true)) {
                updateConnectionIntentRetry();
                return;
            }
            if (!stillRequested() || keyPool_->busy()) {
                updateConnectionIntentRetry();
                return;
            }
            pendingPoolKeyId_ = key;
            poolConnectRequested_ = true;
            keyPool_->stageForConnection(key);
        } else if (!awaitingConfiguredAgent_ && !clientPolicyRestricted() &&
            configureMobileServiceFailover()) {
            startConnection(false);
        } else if (!poolSourceActive_) handleClientLifecycleChange();
    }
    updateConnectionIntentRetry();
}

bool ClientOrchestrator::connectionActivity() const noexcept
{
    // An outstanding Connect, adoption or automatic failover keeps its current
    // fast health/recovery path even while its window is hidden.
    return poolConnectRequested_ || connectionRequested_ || serviceConnectionActive_ || homeConnectionActionPending_ ||
        (!ProtectionAuthorityRequiredForAdoption && (desktopConnectionIntentToRestore_ || desktopOwnerStopPending_)) ||
        pendingCommand_ == PendingCommand::Start || pendingCommand_ == PendingCommand::Retry ||
        (core_ && (online() || busy()));
}

bool ClientOrchestrator::localPollingDormant() const noexcept
{
    return !mobileApplicationActive_ || (!windowVisible_ && !connectionActivity());
}

void ClientOrchestrator::updateLocalPolling()
{
    const bool dormant = localPollingDormant();
    constexpr int DormantInterval = 60000;
#ifdef _WIN32
    const bool hiddenOnline = !windowVisible_ && online() && !busy() && !stopping() &&
        !serviceRecoveryPending() && !protectedReconnectPending_ && !desktopOwnerStopPending_;
#else
    constexpr bool hiddenOnline = false;
#endif
    std::size_t timerIndex = 0U;
    for (const auto& entry : {std::pair{&serviceDiscoveryTimer_, hiddenOnline ? 10000 : 2500},
             {&openVpnLanTimer_, hiddenOnline ? (std::max)(5000, activeOpenVpnLanIntervalMs_) : activeOpenVpnLanIntervalMs_},
             {&protectionStatusTimer_, hiddenOnline ? 5000 : 1000},
             {&networkChangeTimer_, 250}, {&diagnosticsTimer_, activeDiagnosticsIntervalMs_},
             {&connectionIntentRetryTimer_, ConnectionIntentRetryIntervalMs}}) {
        auto& paused = mobilePausedPolling_[timerIndex++];
        if (!mobileApplicationActive_) {
            paused = paused || entry.first->isActive();
            entry.first->stop();
            continue;
        }
        const int interval = dormant ? DormantInterval : entry.second;
        if (entry.first->interval() != interval) entry.first->setInterval(interval);
        if (paused) { paused = false; entry.first->start(); }
    }
    if (dormant) healthTimer_.stop();
    clientLifecycle_->setConnectionActive(connectionActivity());
    // IPC completion/state publication reaches here. Drain an observed event
    // as soon as its previous call settles instead of waiting for the 60 s
    // dormant fallback. Posting avoids re-entering a core publication.
    if (mobileApplicationActive_ && networkEventPending_ && !reentryBlocked() && !(configuredPersistentCore_ && busy()))
        networkEventRetryTimer_.start(0);
}

void ClientOrchestrator::setWindowVisible(const bool visible)
{
    if (windowVisible_ == visible) return;
    const bool wasDormant = localPollingDormant();
#ifdef _WIN32
    const bool reconcileOnReveal = wasDormant || online();
#else
    const bool reconcileOnReveal = wasDormant;
#endif
    windowVisible_ = visible;
    updateLocalPolling();
    clientLifecycle_->setWindowVisible(visible);
    emit windowVisibleChanged();
    updateHealthPolling();
    if (visible && reconcileOnReveal) {
        // Observe service-owned state before a subsequent user command; these
        // are local requests and do not trigger unrelated server refreshes.
        refreshServiceSession();
        if (openVpnLanWorker_) refreshOpenVpnLanStatus();
        refreshProtectionStatus();
        if (wasDormant) pollNetworkChanges();
    }
}

void ClientOrchestrator::installNetworkEventCallback()
{
    if (!failoverPersistenceRuntime_ || !failoverPersistenceRuntime_->networkChangeMonitor) return;
    failoverPersistenceRuntime_->networkChangeMonitor->setEventCallback(
        [controller = QPointer<ClientOrchestrator>(this)] {
            if (controller) QMetaObject::invokeMethod(controller, [controller] {
                if (controller) {
                    controller->networkEventPending_ = true;
                    controller->drainNetworkEvent();
                }
            }, Qt::QueuedConnection);
        });
}

void ClientOrchestrator::drainNetworkEvent()
{
    if (!mobileApplicationActive_) return;
    if (!networkEventPending_) return;
    // A native event may arrive inside runAgentCall's nested event loop.
    // Coalesce the event burst and retry only the temporary in-flight call;
    // long-lived protection suspension must not create a fast idle poll.
    if (agentCallInFlight() || emittingFromCore_) {
        if (!networkEventRetryTimer_.isActive()) networkEventRetryTimer_.start(100);
        return;
    }
    if (protectionBlocksConnectionWork() || (configuredPersistentCore_ && busy())) return;
    networkEventPending_ = false;
    networkEventRetryTimer_.stop();
    pollNetworkChanges();
}

void ClientOrchestrator::updateExitConstraint()
{
    auto constraint = !poolSourceActive_ && clientLifecycleConfigured()
        ? currentExitConstraint() : ExitConstraint{};
    if (constraint == exitConstraint_ && !exitConstraintPending_ && !forbiddenExitActive()) {
        return;
    }
    const bool wasBlocked = exitConstraint_.blocked();
    exitConstraint_ = std::move(constraint);
    exitConstraintPending_ = true;
    std::unordered_set<std::string> eligible;
    QString constraintError;
    const bool constrained = hasRouteConstraints();
    const bool strictScopeAvailable = !constrained ||
        eligibleCandidateIdsForConstraints(managedProtocolPin_, eligible, constraintError);
    if (state() != failover::ConnectionState::Disconnected && connectionRequested_) {
        // Cold selection uses today's exit and pin even while the active
        // path remains healthy outside the new preferred pool.
        if (!constrained) core_->setRecoveryCandidateConstraint(std::nullopt);
        else {
            if (!strictScopeAvailable) eligible = candidateIdsForExitRecovery();
            if (auto* control = dynamic_cast<agent::ILocalAgentSessionControl*>(configuredAgent_.get()))
                control->retireExcludedPendingConnect(eligible);
            core_->setRecoveryCandidateConstraint(eligible);
        }
    }
    // Without a usable route the working path stays, except when the user
    // accepts no other exit and that path leaves through one.
    const bool forbidden = forbiddenExitActive();
    if (!strictScopeAvailable) {
        routePreferenceError_ = constraintError;
        if (!forbidden) {
            if (state() != failover::ConnectionState::Disconnected) (void)applyStandbyCandidateConstraint();
            (void)applyPendingExitConstraint();
            return;
        }
    }
    if (state() != failover::ConnectionState::Disconnected) {
        // Connected through an entry that does not reach the chosen exit:
        // its traffic would leave through the previous one. Reconnect
        // through an entry that does.
        const auto* active = activeCandidate();
        // The Android service owns a plan fixed at start. Desktop can update
        // both candidate sets in place when the current path still qualifies.
#if defined(__ANDROID__)
        constexpr bool needsReconnect = true;
#else
        const bool needsReconnect = active && !exitAdmits(*active);
#endif
        if (connectionRequested_ && active &&
            (forbidden || core_->activeCandidateStillPublished(candidates_)) && needsReconnect) {
            const auto generation = splitTunnelUpdateGeneration_;
            auto selection = clientLifecycle_->exitIntentObservation();
            if (const auto& exits = clientLifecycle_->exits(); exits && exits->available)
                selection.requestedCode = QString::fromStdString(exits->current);
            if (!disconnectForReconnect()) {
                if (!selection.requestedCode.isEmpty()) {
                    deferredExitNotice_ = std::move(selection);
                    emit homeActionErrorChanged();
                }
                publishConnectionChange();
                return;
            }
            if (generation != splitTunnelUpdateGeneration_) return;
            if (state() != failover::ConnectionState::Disconnected) {
                routePreferenceError_ = QStringLiteral("connection_locked");
                publishConnectionChange();
                return;
            }
            if (!applyPendingExitConstraint() && !exitConstraint_.required) {
                publishConnectionChange();
                return;
            }
            publishConnectionChange();
            startConnection(false);
        } else {
            const bool applied = applyPendingExitConstraint();
            if (exitConstraintPending_) (void)applyStandbyCandidateConstraint();
            // A request that waited for the required exit goes on at once.
            else if (applied && wasBlocked && connectionRequested_ && !activeCandidate()) startConnection(false);
        }
        return;
    }
    if (applyPendingExitConstraint() && wasBlocked && connectionRequested_ && !activeCandidate())
        startConnection(false);
}

bool ClientOrchestrator::applyPendingExitConstraint()
{
    if (!exitConstraintPending_) return core_->eligibleCandidateCount() > 0U;
    if (state() != failover::ConnectionState::Disconnected) {
#if !defined(__ANDROID__)
        // A transition can temporarily refuse a live update. Leave it pending
        // until the core publishes a settled state, including after recovery.
        if (activeCandidate() || connectionRequested_) {
            std::optional<std::unordered_set<std::string>> scope;
            QString error;
            if ((!hasRouteConstraints() ||
                    eligibleCandidateIdsForConstraints(managedProtocolPin_, scope.emplace(), error)) &&
                core_->setEligibleCandidateIdsKeepingActive(std::move(scope))) {
                exitConstraintPending_ = false;
                if (routePreferenceError_ == QStringLiteral("no_eligible_candidate")) routePreferenceError_.clear();
                (void)applyStandbyCandidateConstraint();
            }
        }
#endif
        return core_->eligibleCandidateCount() > 0U;
    }
    exitConstraintPending_ = false;
    if (applyManagedProtocolConstraint()) {
        if (routePreferenceError_ == QStringLiteral("no_eligible_candidate")) routePreferenceError_.clear();
        (void)applyStandbyCandidateConstraint();
        return true;
    }
    routePreferenceError_ = QStringLiteral("no_eligible_candidate");
    (void)applyStandbyCandidateConstraint();
    if (connectionRequested_ || exitConstraint_.active()) {
        core_->setRecoveryCandidateConstraint(candidateIdsForExitRecovery());
        exitConstraintPending_ = connectionRequested_;
        return core_->eligibleCandidateCount() > 0U;
    }
    return false;
}

void ClientOrchestrator::refreshDisplayedTrafficSample() noexcept
{
    const std::uint64_t generation = core_->activeGeneration();
    if (!online()) {
        displayedActiveGeneration_ = generation;
        displayedSessionReceivedBytes_ = 0U;
        displayedSessionSentBytes_ = 0U;
        return;
    }
    if (generation == 0U || generation != displayedActiveGeneration_) {
        displayedActiveGeneration_ = generation;
        displayedSessionReceivedBytes_ = 0U;
        displayedSessionSentBytes_ = 0U;
        return;
    }
    const failover::HealthSnapshot& sample = core_->lastHealthSample();
    displayedSessionReceivedBytes_ = sample.rxBytes;
    displayedSessionSentBytes_ = sample.txBytes;
}

void ClientOrchestrator::recordPrimaryReadyNotification()
{
    if (!core_ || core_->state() != failover::ConnectionState::Online) return;
    const auto identity = std::pair{diagnosticsCoreEpoch_, core_->activeGeneration()};
    if (lastPrimaryReadyNotification_ == identity) return;
    lastPrimaryReadyNotification_ = identity;
#if defined(__linux__) && !defined(__ANDROID__)
    rememberDesktopConnectionIntent();
#endif
    diagnostics::record(diagnostics::Event::PrimaryReadyNotification, {
        {diagnostics::Field::Operation, requestGeneration_},
        {diagnostics::Field::RoleGeneration, core_->activeGeneration()},
        {diagnostics::Field::ConnectionState, static_cast<std::uint64_t>(core_->state())},
        {diagnostics::Field::ProtectionState, static_cast<std::uint64_t>(core_->protectionState())},
    });
}

void ClientOrchestrator::reconcileDeferredRouteNotices(const bool splitPolicyApplied)
{
    bool changed = false;
    if (splitPolicyApplied && !deferredSplitPolicyNotice_.isEmpty()) {
        deferredSplitPolicyNotice_.clear();
        changed = true;
    }
    if (deferredExitNotice_ && !poolSourceActive_) {
        const auto& exits = clientLifecycle_->exits();
        const auto* active = activeCandidate();
        const auto request = clientLifecycle_->exitIntentObservation();
        if (request.accountGeneration != deferredExitNotice_->accountGeneration) {
            deferredExitNotice_.reset();
            changed = true;
        } else if (exits && exits->available && active && !request.pending) {
            if (request.sequence > deferredExitNotice_->sequence && request.succeeded)
                deferredExitNotice_ = request;
            const auto exitCode = deferredExitNotice_->requestedCode.toStdString();
            const auto selected = std::ranges::find(exits->options, exitCode, &client::ExitOption::code);
            if (exits->current == exitCode && selected != exits->options.end() && !selected->region.empty() &&
                (selected->entries.empty() ||
                    std::ranges::find(selected->entries, active->entryCode) != selected->entries.end())) {
                const auto& health = core_->lastHealthSample();
                const bool verifiedRegion = lastHealthObservationAt_ &&
                    std::chrono::steady_clock::now() - *lastHealthObservationAt_ <= 45s && health.telemetryAvailable &&
                    health.engineHealthy && health.nativeAuthenticated && !health.hardFailure && health.probeFresh &&
                    health.egressVerified() && !health.actualExitRegion.empty();
                const bool applied = verifiedRegion ? health.actualExitRegion == selected->region
                    : configuredProfile_ && configuredExitRegion_ == selected->region &&
                        core_->activeCandidateStillPublished(candidates_);
                if (applied) {
                    deferredExitNotice_.reset();
                    changed = true;
                }
            }
        }
    }
    if (changed) emit homeActionErrorChanged();
}

void ClientOrchestrator::publishConnectionChange()
{
    if (runtimeIntent_) checkpointRuntimeIntent();
#if defined(__linux__) && !defined(__ANDROID__)
    if (desktopConnectionIntentEnabled_ && connectionRequested_ && !stopping() &&
        !serviceRecoveryPending() && core_->lastErrorCode() == "profile_not_applied") {
        beginServiceRecovery();
        QTimer::singleShot(0, this, &ClientOrchestrator::refreshServiceSession);
    }
#endif
    // A required exit leaves no other route to try. Once its own have failed,
    // only a newer list or profile can bring it back: do not hold them.
    const bool exitUnreached = exitConstraint_.required && connectionRequested_ && !busy() && !activeCandidate() &&
        (core_->automaticRecoveryPending() || !core_->lastErrorCode().empty());
    if (online() || (!busy() && !core_->automaticRecoveryPending()) || waitingForRequiredExit() || exitUnreached)
        clientLifecycle_->setConnectionProofPending(false);
    if (!busy()) clientLifecycle_->setRequiredExitUnreached(exitUnreached);
    if (!connectionRequested_ || connectionValidityRenewalGeneration_ != requestGeneration_)
        connectionValidityRenewalProfile_.reset();
    if (state() == failover::ConnectionState::Online &&
        std::pair{diagnosticsCoreEpoch_, core_->activeGeneration()} != protectedReconnectOrigin_) {
        protectedReconnectPending_ = false;
        protectedReconnectEpoch_.reset();
        pendingProtectedReconnectRequest_.reset();
    }
    // Dynamic own WG grants are one-activation, bounded leases in the
    // privileged service. A retired lease is recovered only through a fresh
    // control-only revision and a new authenticated roster, preserving intent.
    if (poolSourceActive_ && connectionRequested_ && !ownLocalNetworkBootstrapQueued_ &&
        !ownLocalNetworkStagePending_ && ownLocalNetworkRestageKey_.isEmpty() &&
        core_->lastErrorCode()=="profile_expired" && keyPool_ && ownLocalNetworks_) {
        const auto metadata=keyPool_->metadataForKey(selectedPoolKeyId_);
        if (metadata && metadata->localNetwork) {
            ownLocalNetworkRoutesRejected_=true;ownLocalNetworkBootstrapQueued_=true;
            const auto key=selectedPoolKeyId_;const auto generation=requestGeneration_;
            QTimer::singleShot(100,this,[this,key,generation] {
                ownLocalNetworkBootstrapQueued_=false;
                if (poolSourceActive_ && selectedPoolKeyId_==key && requestGeneration_==generation &&
                    connectionRequested_ && !stopping() && !poolConnectionPending()) retry();
            });
        }
    }
    if (keyPool_) {
        keyPool_->setConnectionActive(applicationResetBusy_ || busy() || stopping() || poolConnectionPending());
        keyPool_->setTunnelUp(core_->canDisconnect() || serviceSessionPresent_ || serviceStopProtectionRetained_);
    }
    // Path failures expire on recovery. Machine admission and deferred route
    // changes require evidence tied to the active tunnel.
    if (online() && (state() == failover::ConnectionState::Online || trafficProtected())) {
        const auto handle = core_->activeTunnelHandle();
        const auto* control = dynamic_cast<const agent::ILocalAgentSessionControl*>(configuredAgent_.get());
        const bool canReadPath = handle && control && !agentCallInFlight();
        const auto acceptedConnect = canReadPath ? control->activeConnectSequence(*handle) : 0U;
        const bool freshAdmission = acceptedConnect != 0U &&
            (control != homeErrorConnectReceipt_.first || acceptedConnect > homeErrorConnectReceipt_.second);
        const bool splitPolicyApplied = canReadPath &&
            (!deferredSplitPolicyNotice_.isEmpty() || isSplitPolicyAdmissionError(homeActionErrorCode_)) &&
            control->activeSplitPolicyCurrent(*handle);
        reconcileDeferredRouteNotices(splitPolicyApplied);
        const auto ready = std::pair{diagnosticsCoreEpoch_, core_->activeGeneration()};
        if (splitPolicyApplied || (!agentCallInFlight() &&
                (homeReadyConnection_ != ready || homeConnectionActionPending_))) {
            homeReadyConnection_ = ready;
            homeConnectionActionPending_ = false;
            const bool conflicting = hasForeignVpnConflict() && refreshForeignVpnConflict();
            const bool pending = conflicting ||
                (homeErrorNeedsFreshAdmission(homeActionErrorCode_) && !freshAdmission) ||
                (isSplitPolicyAdmissionError(homeActionErrorCode_) && !splitPolicyApplied) ||
                homeActionErrorCode_ == QStringLiteral("service_stop_unconfirmed") ||
                homeActionErrorCode_ == QStringLiteral("linux_startup_recovery_failed");
            if (!pending) {
                connectionFailure_.clear();
                otherVpnName_.clear();
                clearHomeActionError();
            }
        }
    } else if (!online()) {
        homeReadyConnection_.reset();
    }
    (void)applyPendingExitConstraint();
    // These are cached controller/adapter observations, never an extra native
    // health probe. Do not flood the log with unchanged polling snapshots.
    const auto observed = std::pair{state(), core_->protectionState()};
    clientLifecycle_->setConnectionOnline(online());
    if (!poolSourceActive_ && connectionRequested_ && configuredProfile_) {
        const auto& refusal = core_->lastErrorCode();
        const bool rejectedValidity = refusal == "mobile_activation_clock_untrusted" ||
            refusal == "mobile_activation_profile_expired" ||
            refusal == "mobile_activation_profile_not_yet_valid" ||
            refusal == "mobile_profile_validity_rejected" ||
            refusal == "clock_untrusted" || refusal == "profile_expired" || refusal == "profile_not_yet_valid";
        if (rejectedValidity && (connectionValidityRenewalProfile_ != configuredProfile_ ||
                connectionValidityRenewalGeneration_ != requestGeneration_)) {
            const auto failedProfile = *configuredProfile_;
            const auto generation = requestGeneration_;
            connectionValidityRenewalProfile_ = failedProfile;
            connectionValidityRenewalGeneration_ = generation;
            // Retiring a binding must not replace core_ within its own state
            // publication. Stop can clear intent before this queued callback.
            QTimer::singleShot(0, this, [this, failedProfile, generation] {
                if (!poolSourceActive_ && connectionRequested_ && requestGeneration_ == generation &&
                    configuredProfile_ == failedProfile &&
                    connectionValidityRenewalProfile_ == failedProfile && (!runtimeIntent_ || runtimeIntentCurrent()))
                    clientLifecycle_->requestProfileRenewalAfterConnectionFailure(failedProfile);
            });
        }
    }
    if (connectionRequested_ &&
        configuredPersistentCore_ &&
        !awaitingConfiguredAgent_ &&
        ((observed.first == failover::ConnectionState::Disconnected &&
          observed.second == failover::ProtectionState::Unprotected) ||
         (observed.first == failover::ConnectionState::OfflineProtected &&
          !core_->activeCandidate() && !core_->lastErrorCode().empty()))) {
        // Pending recovery keeps the original user request alive while the
        // controller waits for its next attempt or for an admission gate.
        const bool renewingRequestedProfile = connectionValidityRenewalProfile_ == configuredProfile_ &&
            connectionValidityRenewalProfile_.has_value() &&
            connectionValidityRenewalGeneration_ == requestGeneration_;
        // Linux consumes the saved request after underlay admission, before
        // its queued Connect has started. Keep that desktop request across
        // this idle publication, just as on a service-owned desktop.
        if (((!ProtectionAuthorityRequiredForAdoption && !desktopConnectionIntentEnabled_) || runtimeIntent_) &&
            !serviceRecoveryPending() && !core_->automaticRecoveryPending() &&
            !ownLocalNetworkBootstrapQueued_ && !renewingRequestedProfile) {
            connectionRequested_ = false;
            ++requestGeneration_;
        }
        const auto error = QString::fromStdString(core_->lastErrorCode());
        if (otherVpnName_.isEmpty() && (!error.isEmpty() || homeConnectionActionPending_) &&
            !isEgressDiagnosticError(error)) {
            const bool machineError = error == QStringLiteral("machine_busy") ||
                error == QStringLiteral("cleanup_required") ||
                error == QStringLiteral("cleanup_failure") ||
                error == QStringLiteral("recovery_required") ||
                error == QStringLiteral("recovery_failure") ||
                error == QStringLiteral("journal_failure") ||
                error == QStringLiteral("clock_untrusted") ||
                error == QStringLiteral("unavailable") ||
                error == QStringLiteral("authentication_required") ||
                error.startsWith(QStringLiteral("profile_")) ||
                error.startsWith(QStringLiteral("protection_")) ||
                error == QStringLiteral("selection_mismatch");
            static const QStringList specificErrors{
                QStringLiteral("engine_exited"), QStringLiteral("engine_start_failure"),
                QStringLiteral("driver_upgrade_required"), QStringLiteral("network_unavailable"), QStringLiteral("backend_unavailable"),
                QStringLiteral("foreign_vpn_full_tunnel"), QStringLiteral("foreign_vpn_transport_unsupported"),
                QStringLiteral("foreign_vpn_transport_untrusted"), QStringLiteral("foreign_vpn_inventory_unavailable"),
                QStringLiteral("direct_lan_choice_unavailable"), QStringLiteral("direct_lan_snapshot_unavailable"),
                QStringLiteral("split_policy_invalid"),
                QStringLiteral("split_policy_update_failed"),
                QStringLiteral("application_split_protocol_unavailable"),
                QStringLiteral("application_split_amneziawg_unsupported"),
                QStringLiteral("routing_rule_network_unsupported"),
                QStringLiteral("unsupported_protocol"), QStringLiteral("capability_unavailable"),
                QStringLiteral("endpoint_resolution_failure"), QStringLiteral("connect_deadline_exceeded"),
                QStringLiteral("protocol_version_mismatch"), QStringLiteral("invalid_configuration"),
                QStringLiteral("configuration_failure"), QStringLiteral("decryption_failure"),
                QStringLiteral("network_guard_failure"), QStringLiteral("network_commit_failure"),
                QStringLiteral("adapter_creation_failure"), QStringLiteral("adapter_state_failure"),
                QStringLiteral("no_handshake"), QStringLiteral("rx_stalled"),
                QStringLiteral("handshake_timeout"), QStringLiteral("connection_timeout"), QStringLiteral("peer_rx_stalled"),
                QStringLiteral("stale_handshake"),
                QStringLiteral("certificate_pin_failure"), QStringLiteral("unauthorized"),
                QStringLiteral("adapter_operation_timeout"), QStringLiteral("userspace_retirement_debt")};
            connectionFailure_ = error == QStringLiteral("unauthorized")
                ? QStringLiteral("connection_unauthorized")
                : (machineError || specificErrors.contains(error)) ? error : QStringLiteral("connect_failed");
            // A native failure may end an already-established user request,
            // after its initial Connect spinner has gone. Its fixed reason
            // still belongs on the same one-line action result.
            if (homeConnectionActionPending_ || machineError || specificErrors.contains(error))
                setHomeActionError(connectionFailure_);
        }
        homeConnectionActionPending_ = false;
    }
    // Missing proof is unknown, not a failed check. Retain an observed
    // failure for this path until fresh success or the path ends.
    if (online()) {
        if (egressCheckGeneration_ != core_->activeGeneration()) {
            egressCheckGeneration_ = core_->activeGeneration();
            egressCheckFailing_ = false;
        }
        const auto& health = core_->lastHealthSample();
        if (health.egressCheckFailed) {
            egressCheckFailing_ = true;
        } else if (health.probeFresh && health.egressVerified()) {
            egressCheckFailing_ = false;
        }
    } else {
        egressCheckGeneration_ = 0U;
        egressCheckFailing_ = false;
    }
    refreshDisplayedTrafficSample();
    const auto* candidate = activeCandidate();
    const auto* protocol = candidate ? agent::findProtocolDescriptor(candidate->protocol) : nullptr;
    diagnostics::LocalDiagnosticProtocol diagnosticProtocol = candidate
        ? diagnostics::LocalDiagnosticProtocol::Unknown : diagnostics::LocalDiagnosticProtocol::None;
    if (protocol) {
        switch (protocol->engine) {
        case agent::ProtocolEngineKind::WireGuard: diagnosticProtocol = diagnostics::LocalDiagnosticProtocol::WireGuard; break;
        case agent::ProtocolEngineKind::AmneziaWireGuard: diagnosticProtocol = diagnostics::LocalDiagnosticProtocol::AmneziaWg; break;
        case agent::ProtocolEngineKind::Hysteria2: diagnosticProtocol = diagnostics::LocalDiagnosticProtocol::Hysteria2; break;
        case agent::ProtocolEngineKind::XrayReality: diagnosticProtocol = diagnostics::LocalDiagnosticProtocol::Xray; break;
        default: break;
        }
    }
    std::string diagnosticSelection = std::to_string(diagnosticsCoreEpoch_) + ":" +
        (candidate ? candidate->id : std::string{}) + ":" + std::to_string(static_cast<unsigned>(observed.first));
    if (configuredProfile_) diagnosticSelection += ":" + configuredProfile_->profileId + ":" +
        configuredProfile_->deviceId + ":" + std::to_string(configuredProfile_->manifestVersion);
    clientLifecycle_->setDiagnosticsRouteContext(core_->activeGeneration(), std::move(diagnosticSelection), diagnosticProtocol);
    const auto protocolCode = protocol ? static_cast<std::uint64_t>(protocol->engine) + 1U : 0U;
    // Each automatic switch is logged once, with what triggered it, so a
    // switch the user noticed can be explained afterwards.
    if (loggedSwitchCoreEpoch_ != diagnosticsCoreEpoch_) {
        loggedSwitchCoreEpoch_ = diagnosticsCoreEpoch_;
        loggedSwitchSequence_ = 0U;
    }
    if (core_->switchSequence() > loggedSwitchSequence_) {
        loggedSwitchSequence_ = core_->switchSequence();
        const auto& health = core_->lastSwitchHealthInputs();
        diagnostics::record(diagnostics::Event::RouteSwitched, {
            {diagnostics::Field::Operation, static_cast<std::uint64_t>(core_->lastSwitchReason())},
            {diagnostics::Field::Protocol, protocolCode},
            {diagnostics::Field::Count, loggedSwitchSequence_},
            {diagnostics::Field::HandshakeAgeBucket, health.handshakeAgeBucket},
            {diagnostics::Field::PeerRxDelta, health.peerRxDelta},
            {diagnostics::Field::ProbeState, health.probeState},
            {diagnostics::Field::PeerStatisticsAvailable, health.peerStatisticsAvailable ? 1U : 0U},
            {diagnostics::Field::SwitchDecision, health.decision},
        });
    }
    if (!lastDiagnosticConnectionState_ || *lastDiagnosticConnectionState_ != observed ||
        lastDiagnosticProtocol_ != protocolCode) {
        lastDiagnosticConnectionState_ = observed;
        lastDiagnosticProtocol_ = protocolCode;
        diagnostics::record(diagnostics::Event::ConnectionStateChanged, {
            {diagnostics::Field::ConnectionState, static_cast<std::uint64_t>(observed.first)},
            {diagnostics::Field::ProtectionState, static_cast<std::uint64_t>(observed.second)},
            {diagnostics::Field::Protocol, protocolCode},
            {diagnostics::Field::ManifestVersion,
                configuredProfile_ ? configuredProfile_->manifestVersion : 0U},
        });
    }
    recordPrimaryReadyNotification();
    emit connectionChanged();
    // LAN usability also depends on the managed parent. The service owns its
    // teardown when that parent stops/rebinds; do not race it with a second
    // disconnect command or falsely present a stale LAN snapshot as usable.
    if (openVpnLanWorker_) emit openVpnLanChanged();
    updateLocalPolling();
    updateConnectionIntentRetry();
}

} // namespace devour::app
