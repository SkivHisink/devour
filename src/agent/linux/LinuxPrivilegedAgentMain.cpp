#if defined(__linux__)

#include "agent/OpenVpnAdapter.h"
#include "agent/linux/LinuxAgentEncryptionIdentityStore.h"
#include "agent/linux/LinuxAmneziaWireGuardDeviceApi.h"
#include "agent/linux/LinuxAmneziaWireGuardRuntime.h"
#include "agent/linux/LinuxAmneziaWireGuardVpnAdapter.h"
#include "agent/linux/LinuxBaselineConnectivity.h"
#include "agent/linux/LinuxHysteria2Runtime.h"
#include "agent/linux/LinuxHysteria2NetworkApi.h"
#include "agent/linux/LinuxNftablesLeakGuardApi.h"
#include "agent/linux/LinuxNetworkRestore.h"
#include "agent/linux/LinuxNetworkRestoreNative.h"
#include "agent/linux/LinuxOpenVpnRuntime.h"
#include "agent/linux/LinuxPolkitAuthorizer.h"
#include "agent/linux/LinuxRootJournalStore.h"
#include "agent/linux/LinuxRootSealedRecordStore.h"
#include "agent/linux/LinuxRouteNetlinkApi.h"
#include "agent/linux/LinuxSealedRuntimeJournal.h"
#include "agent/linux/LinuxSealedUserspaceRuntimeJournal.h"
#include "agent/linux/LinuxStartupRecoveryRestart.h"
#include "agent/linux/LinuxTunnelInterfaceApi.h"
#include "agent/linux/LinuxTrafficJournal.h"
#include "agent/linux/LinuxUserspaceNftablesLeakGuardApi.h"
#include "agent/linux/LinuxUserspaceNetworkConfigurationApi.h"
#include "agent/linux/LinuxUserspaceProcessApi.h"
#include "agent/linux/LinuxVpnAgentBackend.h"
#include "agent/linux/LinuxProfileValidityStore.h"
#include "agent/ProfileValidityProof.h"
#include "agent/linux/QtLinuxTunnelRouteApi.h"
#include "agent/linux/LinuxWireGuardNetlinkApi.h"
#include "agent/linux/LinuxWireGuardVpnAdapter.h"
#include "agent/linux/LinuxXrayEndpointUnderlayApi.h"
#include "agent/linux/LinuxXrayRealityRuntime.h"
#include "agent/linux/QtLinuxPrivilegedAgentHost.h"
#include "agent/linux/QtLinuxNetworkRestoreHost.h"
#include "agent/linux/QtLinuxResolvedDnsApi.h"
#include "agent/linux/QtLinuxResolvedHostnameApi.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticLogSwitch.h"

#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusReply>
#include <QDebug>
#include <QFile>
#include <QSaveFile>
#include <QSocketNotifier>
#include <QTimer>

#include <fcntl.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace {

void publishPackageReadiness()
{
    const auto invocation = qgetenv("INVOCATION_ID");
    if (invocation.size() != 32 || QByteArray::fromHex(invocation).toHex() != invocation)
        return;
    const auto record = QByteArray::number(QCoreApplication::applicationPid()) + '\n' + invocation + '\n';
    QSaveFile marker(QStringLiteral("/run/devour-network-ownership/startup-ready-v1"));
    if (!marker.open(QIODevice::WriteOnly) || marker.write(record) != record.size() || !marker.commit())
        qWarning("Devour Linux could not publish installed-agent readiness");
}

class AgentDiagnosticLifetime final {
public:
    AgentDiagnosticLifetime() noexcept
    {
        bool started = false;
        try {
            started = log_.start({
                .directory = "/var/lib/devour-vpn/diagnostics",
                .role = devour::diagnostics::Role::Agent,
            }, devour::agent::LocalAgentProtocolVersion);
        } catch (...) {
        }
        if (!started) qWarning() << "Devour agent diagnostic logging is unavailable";
    }
    ~AgentDiagnosticLifetime()
    {
        log_.stop();
        observeFailure();
    }
    [[nodiscard]] bool setEnabled(const bool enabled) noexcept { return log_.setEnabled(enabled); }
    [[nodiscard]] bool erase() noexcept { return log_.erase(); }
    // Called only by the main-thread timer and main-thread teardown. The
    // logger status is atomic; no filesystem work enters the expiry thread.
    void observeFailure() noexcept
    {
        if (!failureReported_ && devour::diagnostics::status().writeFailed) {
            failureReported_ = true;
            qWarning() << "Devour agent diagnostic logging stopped after a write failure";
        }
    }
    AgentDiagnosticLifetime(const AgentDiagnosticLifetime&) = delete;
    AgentDiagnosticLifetime& operator=(const AgentDiagnosticLifetime&) = delete;

private:
    // Present while the user keeps the log off.
    static constexpr auto OffMarker = "/var/lib/devour-vpn/diagnostics-off-v1";
    [[nodiscard]] static bool storeOff(const bool off)
    {
        if (!off) return QFile::remove(QString::fromLatin1(OffMarker));
        QSaveFile marker(QString::fromLatin1(OffMarker));
        const QByteArray text("RB_DIAGNOSTICS_OFF1\n");
        return marker.open(QIODevice::WriteOnly) && marker.write(text) == text.size() && marker.commit();
    }
    devour::diagnostics::DiagnosticLogSwitch log_{
        [] { return QFile::exists(QString::fromLatin1(OffMarker)); }, storeOff};
    bool failureReported_{false};
};

class DaemonInstanceLock final {
    using RestartReservation = devour::agent::LinuxStartupRestartReservation;

public:
    DaemonInstanceLock() noexcept
    {
        const int directory = open("/var/lib/devour-vpn", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (directory < 0) {
            return;
        }
        struct stat directoryStatus {};
        if (fstat(directory, &directoryStatus) == 0 && S_ISDIR(directoryStatus.st_mode) &&
            directoryStatus.st_uid == 0U && (directoryStatus.st_mode & 0777U) == 0700U) {
            descriptor_ = openat(directory, ".agent.lock",
                O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        }
        close(directory);
        struct stat status {};
        if (descriptor_ >= 0 && fstat(descriptor_, &status) == 0 &&
            S_ISREG(status.st_mode) && status.st_uid == 0U && status.st_nlink == 1U &&
            (status.st_mode & 0777U) == 0600U && flock(descriptor_, LOCK_EX | LOCK_NB) == 0) {
            locked_ = true;
        }
    }
    ~DaemonInstanceLock() { if (descriptor_ >= 0) { close(descriptor_); } }
    DaemonInstanceLock(const DaemonInstanceLock&) = delete;
    DaemonInstanceLock& operator=(const DaemonInstanceLock&) = delete;
    [[nodiscard]] bool locked() const noexcept { return locked_; }
    // Reserve a single automatic retry for this cleanup debt. The locked,
    // root-only inode survives a service replacement and a full rate window.
    [[nodiscard]] RestartReservation reserveStartupRecoveryRestart() const noexcept
    {
        struct stat status {};
        if (!locked_ || fstat(descriptor_, &status) != 0) return RestartReservation::Unavailable;
        if (status.st_size != 0) return RestartReservation::AlreadyUsed;
        return ftruncate(descriptor_, 1) == 0 && fsync(descriptor_) == 0
            ? RestartReservation::Reserved : RestartReservation::Unavailable;
    }
    [[nodiscard]] bool previousStartupRecoveryFailure() const noexcept
    {
        struct stat status {};
        return locked_ && fstat(descriptor_, &status) == 0 && status.st_size == 2;
    }
    [[nodiscard]] bool recordStartupRecoveryFailure() const noexcept
    {
        return locked_ && ftruncate(descriptor_, 2) == 0 && fsync(descriptor_) == 0;
    }
    [[nodiscard]] bool clearStartupRecoveryRestart() const noexcept
    {
        return locked_ && ftruncate(descriptor_, 0) == 0;
    }

private:
    int descriptor_{-1};
    bool locked_{false};
};

volatile sig_atomic_t SignalWriteDescriptor = -1;

extern "C" void terminationSignalHandler(const int signalNumber)
{
    const int descriptor = SignalWriteDescriptor;
    if (descriptor < 0) {
        return;
    }
    const std::uint8_t signal = static_cast<std::uint8_t>(signalNumber);
    const ssize_t ignored = write(descriptor, &signal, sizeof(signal));
    static_cast<void>(ignored);
}

class SignalRelay final {
public:
    SignalRelay()
    {
        if (pipe2(descriptors_.data(), O_CLOEXEC | O_NONBLOCK) != 0) {
            return;
        }
        struct sigaction action {};
        action.sa_handler = terminationSignalHandler;
        sigemptyset(&action.sa_mask);
        action.sa_flags = SA_RESTART;
        if (sigaction(SIGINT, &action, &oldInterrupt_) != 0 ||
            sigaction(SIGTERM, &action, &oldTerminate_) != 0) {
            closeDescriptors();
            return;
        }
        SignalWriteDescriptor = descriptors_[1];
        installed_ = true;
    }

    SignalRelay(const SignalRelay&) = delete;
    SignalRelay& operator=(const SignalRelay&) = delete;

    ~SignalRelay()
    {
        SignalWriteDescriptor = -1;
        if (installed_) {
            (void)sigaction(SIGINT, &oldInterrupt_, nullptr);
            (void)sigaction(SIGTERM, &oldTerminate_, nullptr);
        }
        closeDescriptors();
    }

    [[nodiscard]] bool installed() const noexcept { return installed_; }
    [[nodiscard]] int readDescriptor() const noexcept
    {
        return descriptors_[0];
    }

    void drain() const noexcept
    {
        std::array<std::uint8_t, 32U> buffer{};
        while (read(
                   descriptors_[0], buffer.data(), buffer.size()) > 0) {
        }
    }

private:
    void closeDescriptors() noexcept
    {
        for (int& descriptor : descriptors_) {
            if (descriptor >= 0) {
                close(descriptor);
                descriptor = -1;
            }
        }
    }

    std::array<int, 2U> descriptors_{-1, -1};
    struct sigaction oldInterrupt_ {};
    struct sigaction oldTerminate_ {};
    bool installed_{false};
};

[[nodiscard]] std::int64_t nowUnixMilliseconds() noexcept
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

[[nodiscard]] std::int64_t nowUnixSeconds() noexcept
{
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

[[nodiscard]] devour::profile::SecretBytes copySecret(
    const std::span<const std::uint8_t> value)
{
    return devour::profile::SecretBytes(
        std::vector<std::uint8_t>(value.begin(), value.end()));
}

void disableProcessDumps() noexcept
{
    const rlimit noCore{.rlim_cur = 0U, .rlim_max = 0U};
    (void)setrlimit(RLIMIT_CORE, &noCore);
    (void)prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L);
}

[[nodiscard]] devour::agent::WireGuardIpAddress ipv4(
    const std::array<std::uint8_t, 4U>& bytes) noexcept
{
    devour::agent::WireGuardIpAddress result{
        .family = devour::agent::WireGuardAddressFamily::Ipv4};
    std::copy(bytes.begin(), bytes.end(), result.bytes.begin());
    return result;
}

[[nodiscard]] devour::agent::WireGuardIpAddress ipv6(
    const std::array<std::uint8_t, 16U>& bytes) noexcept
{
    return {
        .family = devour::agent::WireGuardAddressFamily::Ipv6,
        .bytes = bytes,
    };
}

[[nodiscard]] devour::agent::LinuxUserspaceHostNetworkConfiguration
xrayHostNetworkConfiguration()
{
    using namespace devour::agent;
    return {
        .interfaceName = std::string(LinuxXrayRealityTunnelInterfaceName),
        .firewallMark = LinuxXrayRealityFirewallMark,
        .routingTable = LinuxXrayRealityRoutingTable,
        .interfaceAddresses = {
            {.address = ipv4({100U, 100U, 100U, 105U}),
             .prefixLength = 30U},
            {.address = ipv6({
                 0x20U, 0x01U, 0U, 0U, 0U, 0U, 0U, 0U,
                 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xf5U}),
             .prefixLength = 126U},
        },
        .dnsServers = {
            ipv4({1U, 1U, 1U, 1U}),
            ipv6({
                0x26U, 0x06U, 0x47U, 0x00U, 0x47U, 0x00U, 0U, 0U,
                0U, 0U, 0U, 0U, 0U, 0U, 0x11U, 0x11U}),
        },
        .routes = {
            {.address = ipv4({0U, 0U, 0U, 0U}), .prefixLength = 0U},
            {.address = ipv6({}), .prefixLength = 0U},
        },
    };
}

[[nodiscard]] devour::agent::LinuxUserspaceHostNetworkConfiguration
openVpnHostNetworkConfiguration()
{
    using namespace devour::agent;
    return {
        .interfaceName = std::string(LinuxOpenVpnTunnelInterfaceName),
        .firewallMark = LinuxOpenVpnFirewallMark,
        .routingTable = LinuxOpenVpnRoutingTable,
        .configureInterfaceAddresses = false,
        .interfaceAddresses = {},
        .dnsServers = {
            ipv4({1U, 1U, 1U, 1U}),
        },
        .routes = {
            {.address = ipv4({0U, 0U, 0U, 0U}), .prefixLength = 0U},
        },
    };
}

// Keep the systemd Restore interlock at the Linux service boundary. The
// backend calls this admission hook immediately before creating native state.
class RestoreGatedBackend final : public devour::agent::ILinuxPrivilegedAgentBackend {
public:
    RestoreGatedBackend(std::shared_ptr<devour::agent::LinuxVpnAgentBackend> backend,
        std::function<bool(bool)> setDiagnosticsLogging, std::function<bool()> eraseDiagnosticLog)
        : backend_(std::move(backend)), setDiagnosticsLogging_(std::move(setDiagnosticsLogging)),
          eraseDiagnosticLog_(std::move(eraseDiagnosticLog)) {}

    devour::agent::LocalAgentWireResponse handle(const std::string& sender,
        devour::agent::LocalAgentWireRequest request) override
    {
        using namespace devour::agent;
        if (request.command == LocalAgentCommand::ConnectSession)
            return connect(sender, std::move(request), {});
        if (request.command == LocalAgentCommand::SetDiagnosticsLogging) {
            if (request.eraseDiagnosticLog) {
                if (!eraseDiagnosticLog_())
                    return {.requestId = request.context.requestId, .error = LocalAgentError::Unavailable};
                return {.requestId = request.context.requestId,
                    .diagnosticsLogging = devour::diagnostics::status().active};
            }
            if (!request.diagnosticsLogging)
                return {.requestId = request.context.requestId, .error = LocalAgentError::InvalidRequest};
            if (!setDiagnosticsLogging_(*request.diagnosticsLogging))
                return {.requestId = request.context.requestId, .error = LocalAgentError::Unavailable};
            return {.requestId = request.context.requestId, .diagnosticsLogging = request.diagnosticsLogging};
        }
        const auto command = request.command;
        const auto requestDeadline = request.context.deadlineUnixMilliseconds;
        if (command == LocalAgentCommand::DisconnectSession && devour::agent::linuxNetworkRestoreAllowsAgentStart())
            static_cast<void>(rememberLinuxBaselineNetwork(LinuxAgentClock::now() + std::chrono::seconds(1)));
        auto response = backend_->handle(sender, std::move(request));
        // ReleaseProtection follows Disconnect in ordinary Stop. A clean
        // teardown receipt is independent of the bounded connectivity check.
        verifyLinuxOrdinaryStopResponse(command, response, [&] {
            const auto remaining = std::chrono::milliseconds(requestDeadline - nowUnixMilliseconds());
            const auto budget = std::min(remaining, std::chrono::milliseconds(4000));
            const auto debt = budget > std::chrono::milliseconds::zero()
                ? verifyLinuxBaselineNetwork(LinuxAgentClock::now() + budget)
                : std::vector<std::string>{"baseline:deadline-unverified"};
            for (const auto& item : debt) qWarning("Devour ordinary Stop, network check inconclusive (%s)", item.c_str());
            if (!forgetLinuxBaselineNetwork())
                qWarning("Devour ordinary Stop could not retire the pre-connect baseline snapshot");
        });
        return response;
    }

    devour::agent::LocalAgentWireResponse connect(const std::string& sender,
        devour::agent::LocalAgentWireRequest request, const AdmitConnect& admit) override
    {
        using namespace devour::agent;
        if (!linuxPackageHandoffAllowsConnect())
            return {.requestId = request.context.requestId, .error = LocalAgentError::Unavailable};
        return backend_->connect(sender, std::move(request), [&]() -> std::optional<std::uint32_t> {
            if (linuxPackageHandoffAllowsConnect() && linuxNetworkRestoreAllowsAgentStart() &&
                recordLinuxPreConnectBaseline(LinuxAgentClock::now() + std::chrono::seconds(1)) &&
                linuxNetworkRestoreAllowsAgentStart() && linuxPackageHandoffAllowsConnect() && admit) return admit();
            return std::nullopt;
        });
    }

    devour::agent::LocalAgentSessionResult releaseOwnerResources(bool begin) override
    { return backend_->releaseOwnerResources(begin); }

    devour::agent::LocalAgentSessionResult releaseUnownedProtection() override
    { return backend_->releaseUnownedProtection(); }

    void setConnectRetired(std::function<void()> retired) override
    { backend_->setConnectRetired(std::move(retired)); }

    bool acknowledge(const std::string& sender, const std::string& requestId) override
    { return backend_->acknowledge(sender, requestId); }

    void abandon(const std::string& sender, const std::string& requestId) noexcept override
    { backend_->abandon(sender, requestId); }

private:
    std::shared_ptr<devour::agent::LinuxVpnAgentBackend> backend_;
    std::function<bool(bool)> setDiagnosticsLogging_;
    std::function<bool()> eraseDiagnosticLog_;
};

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication application(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("devour-vpn-agent"));
    QCoreApplication::setOrganizationName(QStringLiteral("Devour"));
    umask(0077);
    disableProcessDumps();

    if (geteuid() != 0U) {
        qCritical() << "Devour privileged agent must run as root";
        return 2;
    }

    using namespace devour::agent;
    setLinuxLinkDnsPreservationCheck([](const auto& link, const auto deadline, bool* retained) {
        return revertLinuxRestoreLinkDns(link, nullptr, deadline, retained);
    });
    if (application.arguments().size() == 2 &&
        application.arguments().at(1) == QStringLiteral("--restore-network-service"))
        return runQtLinuxNetworkRestoreService(application);
    if (!linuxNetworkRestoreAllowsAgentStart()) {
        qCritical("Devour VPN startup is gated by network restoration");
        return 4;
    }

    SignalRelay signalRelay;
    if (!signalRelay.installed()) {
        qCritical() << "Devour privileged agent could not install signal relay";
        return 3;
    }
    QSocketNotifier signalNotifier(
        signalRelay.readDescriptor(), QSocketNotifier::Read);
    QObject::connect(
        &signalNotifier, &QSocketNotifier::activated,
        &application, [&]() {
            signalNotifier.setEnabled(false);
            signalRelay.drain();
            application.quit();
        });

    LinuxRootJournalStore rootStore;
    auto journalKey = rootStore.loadOrCreateKey();
    if (!journalKey.loaded()) {
        qCritical().noquote()
            << "Devour root store unavailable:"
            << QString::fromUtf8(linuxRootJournalStoreErrorCode(
                   journalKey.error).data());
        return 4;
    }
    // Acquire before recovery or nft handover: a second root process must not
    // tear down the live daemon's interface before losing the D-Bus name race.
    DaemonInstanceLock instanceLock;
    if (!instanceLock.locked()) {
        qCritical() << "Devour agent is already running or its instance lock is unavailable";
        return 4;
    }
    if (!recordLinuxAgentInvocation()) {
        qCritical("Devour could not record its systemd invocation");
        return 4;
    }
    // Declared before the backend so queued teardown diagnostics are drained
    // only after all backend/watchdog owners have been destroyed, on every exit.
    AgentDiagnosticLifetime diagnostics;
    // The timer/context dies before diagnostics, including early returns.
    QTimer diagnosticStatusTimer;
    QObject::connect(&diagnosticStatusTimer, &QTimer::timeout, &diagnosticStatusTimer,
        [&diagnostics] { diagnostics.observeFailure(); });
    diagnosticStatusTimer.start(2000);
    auto identityKey = copySecret(journalKey.key.bytes());
    auto runtimeKey = copySecret(journalKey.key.bytes());
    auto profileValidityKey = copySecret(journalKey.key.bytes());
    auto releaseFenceKey = std::make_shared<const devour::profile::SecretBytes>(copySecret(journalKey.key.bytes()));
#if defined(DEVOUR_AMNEZIAWG_LINUX_SHA256) && \
    defined(DEVOUR_AMNEZIAWG_LINUX_EXECUTABLE)
    auto amneziaRuntimeKey = copySecret(journalKey.key.bytes());
#endif
#if defined(DEVOUR_HYSTERIA_LINUX_SHA256) && \
    defined(DEVOUR_HYSTERIA_LINUX_EXECUTABLE)
    auto hysteriaRuntimeKey = copySecret(journalKey.key.bytes());
#endif
#if defined(DEVOUR_XRAY_LINUX_SHA256) && \
    defined(DEVOUR_XRAY_LINUX_EXECUTABLE)
    auto xrayRuntimeKey = copySecret(journalKey.key.bytes());
#endif
#if defined(DEVOUR_OPENVPN_LINUX_SHA256) && \
    defined(DEVOUR_OPENVPN_LINUX_EXECUTABLE)
    auto openVpnRuntimeKey = copySecret(journalKey.key.bytes());
#endif
    auto sealedStore = std::make_shared<LinuxRootSealedRecordStore>();
    LinuxAgentEncryptionIdentityStore identityStore(
        sealedStore, std::move(identityKey));
    auto identityLoad = identityStore.loadOrCreate();
    if (!identityLoad.loaded()) {
        qCritical().noquote()
            << "Devour agent identity unavailable:"
            << QString::fromUtf8(agentEncryptionIdentityErrorCode(
                   identityLoad.error).data());
        return 5;
    }
    auto identity = std::make_shared<const AgentEncryptionIdentityMaterial>(
        std::move(*identityLoad.material));
    LinuxPrivilegedAgentServiceConfiguration serviceConfiguration{
        .maximumDeadlineHorizon = LinuxAgentMaximumDeadlineHorizon,
        .nowUnixMilliseconds = nowUnixMilliseconds,
    };
    const auto bus = QDBusConnection::systemBus();
    auto* const busInterface = bus.interface();
    const QDBusReply<QString> busId = busInterface
        ? busInterface->call(QStringLiteral("GetId")) : QDBusMessage{};
    if (!bus.isConnected() || !busId.isValid() || !configureLinuxOwnerReleaseFenceStore(
            serviceConfiguration, sealedStore, releaseFenceKey, busId.value().toStdString())) {
        qCritical() << "Devour Linux owner-release fence store unavailable";
        return 6;
    }
    // Validate every executable before constructing any runtime that could
    // enter native cleanup during destructor unwinding after a failed startup.
#if defined(DEVOUR_AMNEZIAWG_LINUX_SHA256) && \
    defined(DEVOUR_AMNEZIAWG_LINUX_EXECUTABLE)
    const std::filesystem::path amneziaExecutable(DEVOUR_AMNEZIAWG_LINUX_EXECUTABLE);
    if (!verifyLinuxUserspaceExecutableIdentity(amneziaExecutable, DEVOUR_AMNEZIAWG_LINUX_SHA256)) {
        qCritical() << "Devour pinned Linux AmneziaWG executable is unavailable or invalid";
        return 6;
    }
#endif
#if defined(DEVOUR_HYSTERIA_LINUX_SHA256) && \
    defined(DEVOUR_HYSTERIA_LINUX_EXECUTABLE)
    const std::filesystem::path hysteriaExecutable(DEVOUR_HYSTERIA_LINUX_EXECUTABLE);
    if (!verifyLinuxUserspaceExecutableIdentity(hysteriaExecutable, DEVOUR_HYSTERIA_LINUX_SHA256)) {
        qCritical() << "Devour pinned Linux Hysteria2 executable is unavailable or invalid";
        return 6;
    }
#endif
#if defined(DEVOUR_XRAY_LINUX_SHA256) && \
    defined(DEVOUR_XRAY_LINUX_EXECUTABLE)
    const std::filesystem::path xrayExecutable(DEVOUR_XRAY_LINUX_EXECUTABLE);
    if (!verifyLinuxUserspaceExecutableIdentity(xrayExecutable, DEVOUR_XRAY_LINUX_SHA256)) {
        qCritical() << "Devour pinned Linux Xray executable is unavailable or invalid";
        return 6;
    }
#endif
#if defined(DEVOUR_OPENVPN_LINUX_SHA256) && \
    defined(DEVOUR_OPENVPN_LINUX_EXECUTABLE)
    const std::filesystem::path openVpnExecutable(DEVOUR_OPENVPN_LINUX_EXECUTABLE);
    if (!verifyLinuxUserspaceExecutableIdentity(openVpnExecutable, DEVOUR_OPENVPN_LINUX_SHA256)) {
        qCritical() << "Devour pinned Linux OpenVPN executable is unavailable or invalid";
        return 6;
    }
#endif
    auto journal = std::make_shared<LinuxSealedWireGuardRuntimeJournal>(
        sealedStore, std::move(runtimeKey));
    auto routes = makeLinuxRouteNetlinkApi();
    auto dns = makeQtLinuxResolvedDnsApi();
    auto network = makeLinuxNetworkConfigurationApi(
        std::move(routes), std::move(dns));
    auto runtime = std::make_shared<LinuxWireGuardRuntime>(
        makeLinuxWireGuardNetlinkApi(),
        makeLinuxNftablesLeakGuardApi(true),
        std::move(network), std::move(journal));
    std::map<ProtocolEngineKind, std::function<std::optional<LinuxJournalUnderlay>(VpnInstanceHandle)>> journalUnderlays;
    journalUnderlays.emplace(ProtocolEngineKind::WireGuard, [runtime](VpnInstanceHandle) {
        return runtime->trafficJournalUnderlay();
    });
    auto tunnelRouteApi = makeQtLinuxTunnelRouteApi();
    auto wireGuardAdapter = std::make_shared<LinuxWireGuardVpnAdapter>(
        LinuxWireGuardVpnAdapterConfiguration{
            .nowUnixSeconds = nowUnixSeconds,
            .interfaceIndex = [tunnelRouteApi](const std::string& name) {
                return tunnelRouteApi->interfaceIndex(name);
            },
        },
        runtime);
    std::vector<VpnAdapterRegistration> adapterRegistrations{
        {
            .engine = ProtocolEngineKind::WireGuard,
            .adapter = std::move(wireGuardAdapter),
        },
    };
#if defined(DEVOUR_AMNEZIAWG_LINUX_SHA256) && \
    defined(DEVOUR_AMNEZIAWG_LINUX_EXECUTABLE)
    auto amneziaJournal =
        std::make_shared<LinuxSealedWireGuardRuntimeJournal>(
            sealedStore, std::move(amneziaRuntimeKey),
            "amneziawg-runtime-v1",
            "devour-linux-amneziawg-runtime-v1");
    auto amneziaProcess = makeLinuxUserspaceProcessApi();
    auto amneziaRuntime =
        std::make_shared<LinuxAmneziaWireGuardRuntime>(
            makeLinuxAmneziaWireGuardDeviceApi(
                LinuxAmneziaWireGuardDeviceApiConfiguration{
                    .executablePath = amneziaExecutable,
                    .expectedSha256 = DEVOUR_AMNEZIAWG_LINUX_SHA256,
                },
                amneziaProcess),
            makeLinuxNftablesLeakGuardApi(true),
            makeLinuxNetworkConfigurationApi(
                makeLinuxRouteNetlinkApi(), makeQtLinuxResolvedDnsApi()),
            std::move(amneziaJournal));
    journalUnderlays.emplace(ProtocolEngineKind::AmneziaWireGuard, [amneziaRuntime, amneziaProcess](VpnInstanceHandle) {
        auto binding = amneziaRuntime->trafficJournalUnderlay();
        const auto pid = amneziaProcess->trafficJournalProcess();
        if (!binding || pid == 0U) return std::optional<LinuxJournalUnderlay>{};
        binding->enginePid = pid;
        return binding;
    });
    auto amneziaEndpointUnderlay =
        std::make_shared<LinuxXrayEndpointUnderlayApi>(
            makeQtLinuxResolvedHostnameApi(),
            makeLinuxXrayBestRouteApi());
    adapterRegistrations.push_back({
        .engine = ProtocolEngineKind::AmneziaWireGuard,
        .adapter = std::make_shared<LinuxAmneziaWireGuardVpnAdapter>(
            LinuxAmneziaWireGuardVpnAdapterConfiguration{
                .nowUnixSeconds = nowUnixSeconds,
                .interfaceIndex = [tunnelRouteApi](const std::string& name) {
                    return tunnelRouteApi->interfaceIndex(name);
                },
            },
            std::move(amneziaRuntime),
            std::move(amneziaEndpointUnderlay)),
    });
#endif
#if defined(DEVOUR_HYSTERIA_LINUX_SHA256) && \
    defined(DEVOUR_HYSTERIA_LINUX_EXECUTABLE)
    auto hysteriaJournal =
        std::make_shared<LinuxSealedUserspaceRuntimeJournal>(
            sealedStore, std::move(hysteriaRuntimeKey), "hy2");
    auto hysteriaRuntime = std::make_shared<LinuxHysteria2Runtime>(
        LinuxHysteria2RuntimeConfiguration{
            .executablePath = hysteriaExecutable,
            .expectedSha256 = DEVOUR_HYSTERIA_LINUX_SHA256,
        },
        makeLinuxUserspaceProcessApi(),
        makeLinuxUserspaceNftablesLeakGuardApi(true),
        makeLinuxTunnelInterfaceApi(), std::move(hysteriaJournal),
        makeLinuxHysteria2NetworkApi(
            makeLinuxHysteria2RouteNetworkApi(), makeQtLinuxHysteria2DnsApi()));
    journalUnderlays.emplace(ProtocolEngineKind::Hysteria2, [hysteriaRuntime](const VpnInstanceHandle handle) {
        return hysteriaRuntime->trafficJournalUnderlay(handle);
    });
    adapterRegistrations.push_back({
        .engine = ProtocolEngineKind::Hysteria2,
        .adapter = std::make_shared<Hysteria2Adapter>(
            std::move(hysteriaRuntime)),
    });
#endif
#if defined(DEVOUR_XRAY_LINUX_SHA256) && \
    defined(DEVOUR_XRAY_LINUX_EXECUTABLE)
    auto xrayJournal =
        std::make_shared<LinuxSealedUserspaceRuntimeJournal>(
            sealedStore, std::move(xrayRuntimeKey), "xray");
    auto xrayNetwork =
        std::make_shared<LinuxUserspaceNetworkConfigurationApi>(
            xrayHostNetworkConfiguration(),
            makeLinuxNetworkConfigurationApi(
                makeLinuxRouteNetlinkApi(), makeQtLinuxResolvedDnsApi()));
    auto xrayEndpointUnderlay =
        std::make_shared<LinuxXrayEndpointUnderlayApi>(
            makeQtLinuxResolvedHostnameApi(),
            makeLinuxXrayBestRouteApi());
    auto xrayRuntime = std::make_shared<LinuxXrayRealityRuntime>(
        LinuxXrayRealityRuntimeConfiguration{
            .executablePath = xrayExecutable,
            .expectedSha256 = DEVOUR_XRAY_LINUX_SHA256,
        },
        std::move(xrayEndpointUnderlay), makeLinuxUserspaceProcessApi(),
        makeLinuxUserspaceNftablesLeakGuardApi(true),
        makeLinuxTunnelInterfaceApi(), std::move(xrayJournal),
        std::move(xrayNetwork));
    journalUnderlays.emplace(ProtocolEngineKind::XrayReality, [xrayRuntime](const VpnInstanceHandle handle) {
        return xrayRuntime->trafficJournalUnderlay(handle);
    });
    adapterRegistrations.push_back({
        .engine = ProtocolEngineKind::XrayReality,
        .adapter = std::make_shared<XrayRealityAdapter>(
            std::move(xrayRuntime)),
    });
#endif
#if defined(DEVOUR_OPENVPN_LINUX_SHA256) && \
    defined(DEVOUR_OPENVPN_LINUX_EXECUTABLE)
    auto openVpnJournal =
        std::make_shared<LinuxSealedUserspaceRuntimeJournal>(
            sealedStore, std::move(openVpnRuntimeKey), "openvpn");
    auto openVpnNetwork =
        std::make_shared<LinuxUserspaceNetworkConfigurationApi>(
            openVpnHostNetworkConfiguration(),
            makeLinuxNetworkConfigurationApi(
                makeLinuxRouteNetlinkApi(), makeQtLinuxResolvedDnsApi()));
    auto openVpnEndpointUnderlay =
        std::make_shared<LinuxXrayEndpointUnderlayApi>(
            makeQtLinuxResolvedHostnameApi(),
            makeLinuxXrayBestRouteApi());
    auto openVpnRuntime = std::make_shared<LinuxOpenVpnRuntime>(
        LinuxOpenVpnRuntimeConfiguration{
            .executablePath = openVpnExecutable,
            .expectedSha256 = DEVOUR_OPENVPN_LINUX_SHA256,
        },
        std::move(openVpnEndpointUnderlay), makeLinuxUserspaceProcessApi(),
        makeLinuxUserspaceNftablesLeakGuardApi(true),
        makeLinuxTunnelInterfaceApi(), std::move(openVpnJournal),
        std::move(openVpnNetwork));
    journalUnderlays.emplace(ProtocolEngineKind::OpenVpn, [openVpnRuntime](const VpnInstanceHandle handle) {
        return openVpnRuntime->trafficJournalUnderlay(handle);
    });
    adapterRegistrations.push_back({
        .engine = ProtocolEngineKind::OpenVpn,
        .adapter = std::make_shared<OpenVpnAdapter>(
            std::move(openVpnRuntime)),
    });
#endif
    auto adapters = std::make_shared<VpnAdapterRegistry>(
        std::move(adapterRegistrations));
    auto backend = std::make_shared<LinuxVpnAgentBackend>(
        identity, std::move(adapters),
        std::make_shared<AuthenticatedProfileValidityClock>(
            std::make_shared<SystemProfileValidityClock>(), *identity),
        std::make_shared<LinuxSealedProfileValidityStore>(
            sealedStore, std::move(profileValidityKey)), tunnelRouteApi,
        makeLinuxJournalObserver(TrafficJournal::instance()),
        [underlays = std::move(journalUnderlays)](const ProtocolEngineKind engine, const std::uint64_t generation,
            const std::uint32_t index, const VpnInstanceHandle handle) {
            const auto found = underlays.find(engine);
            const auto underlay = found == underlays.end() ? std::nullopt : found->second(handle);
            return makeLinuxJournalSession(engine, generation, index, underlay);
        }, LinuxVpnAgentBackend::StartupRecovery::Deferred);
    auto authorizer = std::make_shared<LinuxPolkitAuthorizer>(
        makeQtLinuxPolkitAuthorityTransport());
    auto service = std::make_shared<LinuxPrivilegedAgentService>(
        std::move(serviceConfiguration),
        std::move(authorizer), std::make_shared<RestoreGatedBackend>(backend,
            [&diagnostics](const bool enabled) { return diagnostics.setEnabled(enabled); },
            [&diagnostics] { return diagnostics.erase(); }));
    QtLinuxPrivilegedAgentHost host(std::move(service), [backend] {
        return backend->startupRecoveryPhase();
    }, instanceLock.previousStartupRecoveryFailure());
    if (!host.start()) {
        qCritical() << "Devour privileged system-bus host failed to start";
        // Native state belongs to a registered instance. Runtime and journal
        // destructors can attempt cleanup, so leave durable recovery to the
        // next process that successfully acquires the name.
        std::_Exit(6);
    }
    const auto reservation = instanceLock.reserveStartupRecoveryRestart();
    if (reservation == LinuxStartupRestartReservation::Unavailable)
        qWarning("Devour Linux startup recovery: automatic retirement disabled because "
                 "the restart budget could not be persisted");
    backend->startRecovery([&instanceLock] {
        if (!instanceLock.clearStartupRecoveryRestart())
            qWarning("Devour Linux startup recovery: could not reset automatic restart budget");
    }, true, retireLinuxStartupGuards);
    QTimer recoveryTimer;
    bool reportedFailure = false;
    QObject::connect(&recoveryTimer, &QTimer::timeout, &recoveryTimer, [&] {
        const auto phase = backend->startupRecoveryPhase();
        if (phase == LinuxStartupRecoveryPhase::Ready) {
            publishPackageReadiness();
            recoveryTimer.stop();
        } else if (phase == LinuxStartupRecoveryPhase::Failed) {
            if (!reportedFailure) {
                reportedFailure = true;
                qCritical("Devour Linux startup recovery failed; use Stop or devour-cli disconnect to retry");
            }
            if (!backend->startupRecoveryRetirementDue()) return;
            recoveryTimer.stop();
            if (!confirmLinuxStartupRecoveryRestart(reservation, [&] {
                if (instanceLock.recordStartupRecoveryFailure()) return true;
                qWarning("Devour Linux startup recovery: automatic retirement disabled because "
                         "the failure notice could not be persisted");
                return false;
            })) return;
            qCritical("Devour Linux startup recovery: issuing the single automatic retirement");
            std::_Exit(LinuxAgentRecoveryExitCode);
        }
    });
    recoveryTimer.start(100);

    const int eventLoopResult = application.exec();
    if (backend->startupRecoveryPhase() != LinuxStartupRecoveryPhase::Ready)
        std::_Exit(eventLoopResult); // systemd can stop a hung worker without touching uncertain protection
    host.stop();
    if (!backend->shutdown()) {
        qCritical() << "Devour privileged agent shutdown requires recovery";
        return 7;
    }
    return eventLoopResult;
}

#endif
