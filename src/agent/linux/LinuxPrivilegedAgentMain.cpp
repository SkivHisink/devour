#if defined(__linux__)

#include "agent/OpenVpnAdapter.h"
#include "agent/linux/LinuxAgentEncryptionIdentityStore.h"
#include "agent/linux/LinuxAmneziaWireGuardDeviceApi.h"
#include "agent/linux/LinuxAmneziaWireGuardRuntime.h"
#include "agent/linux/LinuxAmneziaWireGuardVpnAdapter.h"
#include "agent/linux/LinuxHysteria2Runtime.h"
#include "agent/linux/LinuxHysteria2NetworkApi.h"
#include "agent/linux/LinuxNftablesLeakGuardApi.h"
#include "agent/linux/LinuxOpenVpnRuntime.h"
#include "agent/linux/LinuxPolkitAuthorizer.h"
#include "agent/linux/LinuxRootJournalStore.h"
#include "agent/linux/LinuxRootSealedRecordStore.h"
#include "agent/linux/LinuxRouteNetlinkApi.h"
#include "agent/linux/LinuxSealedRuntimeJournal.h"
#include "agent/linux/LinuxSealedUserspaceRuntimeJournal.h"
#include "agent/linux/LinuxTunnelInterfaceApi.h"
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
#include "agent/linux/QtLinuxResolvedDnsApi.h"
#include "agent/linux/QtLinuxResolvedHostnameApi.h"
#include "diagnostics/DiagnosticLog.h"

#include <QCoreApplication>
#include <QDebug>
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
#include <filesystem>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace {

class AgentDiagnosticLifetime final {
public:
    AgentDiagnosticLifetime() noexcept
    {
        try {
            started_ = devour::diagnostics::start({
                .directory = "/var/lib/devour-vpn/diagnostics",
                .role = devour::diagnostics::Role::Agent,
            });
        } catch (...) {
        }
        if (!started_) {
            qWarning() << "Devour agent diagnostic logging is unavailable";
        } else {
            devour::diagnostics::record(devour::diagnostics::Event::ProcessStarted,
                {{devour::diagnostics::Field::LocalAgentProtocol, devour::agent::LocalAgentProtocolVersion}});
        }
    }
    ~AgentDiagnosticLifetime()
    {
        if (started_) {
            devour::diagnostics::record(devour::diagnostics::Event::ProcessStopping);
            devour::diagnostics::stop();
            observeFailure();
        }
    }
    // Called only by the main-thread timer and main-thread teardown. The
    // logger status is atomic; no filesystem work enters the expiry thread.
    void observeFailure() noexcept
    {
        if (started_ && !failureReported_ && devour::diagnostics::status().writeFailed) {
            failureReported_ = true;
            qWarning() << "Devour agent diagnostic logging stopped after a write failure";
        }
    }
    AgentDiagnosticLifetime(const AgentDiagnosticLifetime&) = delete;
    AgentDiagnosticLifetime& operator=(const AgentDiagnosticLifetime&) = delete;

private:
    bool started_{false};
    bool failureReported_{false};
};

class DaemonInstanceLock final {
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

    using namespace devour::agent;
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
    const std::filesystem::path amneziaExecutable(
        DEVOUR_AMNEZIAWG_LINUX_EXECUTABLE);
    if (!verifyLinuxUserspaceExecutableIdentity(
            amneziaExecutable, DEVOUR_AMNEZIAWG_LINUX_SHA256)) {
        qCritical()
            << "Devour pinned Linux AmneziaWG executable is unavailable or invalid";
        return 6;
    }
    auto amneziaJournal =
        std::make_shared<LinuxSealedWireGuardRuntimeJournal>(
            sealedStore, std::move(amneziaRuntimeKey),
            "amneziawg-runtime-v1",
            "devour-linux-amneziawg-runtime-v1");
    auto amneziaRuntime =
        std::make_shared<LinuxAmneziaWireGuardRuntime>(
            makeLinuxAmneziaWireGuardDeviceApi(
                LinuxAmneziaWireGuardDeviceApiConfiguration{
                    .executablePath = amneziaExecutable,
                    .expectedSha256 = DEVOUR_AMNEZIAWG_LINUX_SHA256,
                },
                makeLinuxUserspaceProcessApi()),
            makeLinuxNftablesLeakGuardApi(true),
            makeLinuxNetworkConfigurationApi(
                makeLinuxRouteNetlinkApi(), makeQtLinuxResolvedDnsApi()),
            std::move(amneziaJournal));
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
    const std::filesystem::path hysteriaExecutable(
        DEVOUR_HYSTERIA_LINUX_EXECUTABLE);
    if (!verifyLinuxUserspaceExecutableIdentity(
            hysteriaExecutable, DEVOUR_HYSTERIA_LINUX_SHA256)) {
        qCritical()
            << "Devour pinned Linux Hysteria2 executable is unavailable or invalid";
        return 6;
    }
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
    adapterRegistrations.push_back({
        .engine = ProtocolEngineKind::Hysteria2,
        .adapter = std::make_shared<Hysteria2Adapter>(
            std::move(hysteriaRuntime)),
    });
#endif
#if defined(DEVOUR_XRAY_LINUX_SHA256) && \
    defined(DEVOUR_XRAY_LINUX_EXECUTABLE)
    const std::filesystem::path xrayExecutable(
        DEVOUR_XRAY_LINUX_EXECUTABLE);
    if (!verifyLinuxUserspaceExecutableIdentity(
            xrayExecutable, DEVOUR_XRAY_LINUX_SHA256)) {
        qCritical()
            << "Devour pinned Linux Xray executable is unavailable or invalid";
        return 6;
    }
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
    adapterRegistrations.push_back({
        .engine = ProtocolEngineKind::XrayReality,
        .adapter = std::make_shared<XrayRealityAdapter>(
            std::move(xrayRuntime)),
    });
#endif
#if defined(DEVOUR_OPENVPN_LINUX_SHA256) && \
    defined(DEVOUR_OPENVPN_LINUX_EXECUTABLE)
    const std::filesystem::path openVpnExecutable(
        DEVOUR_OPENVPN_LINUX_EXECUTABLE);
    if (!verifyLinuxUserspaceExecutableIdentity(
            openVpnExecutable, DEVOUR_OPENVPN_LINUX_SHA256)) {
        qCritical()
            << "Devour pinned Linux OpenVPN executable is unavailable or invalid";
        return 6;
    }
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
            sealedStore, std::move(profileValidityKey)), tunnelRouteApi);
    auto authorizer = std::make_shared<LinuxPolkitAuthorizer>(
        makeQtLinuxPolkitAuthorityTransport());
    LinuxPrivilegedAgentServiceConfiguration serviceConfiguration{
        .maximumDeadlineHorizon = LinuxAgentMaximumDeadlineHorizon,
        .nowUnixMilliseconds = nowUnixMilliseconds,
    };
    auto service = std::make_shared<LinuxPrivilegedAgentService>(
        std::move(serviceConfiguration),
        std::move(authorizer), backend);
    QtLinuxPrivilegedAgentHost host(std::move(service));
    if (!host.start()) {
        qCritical() << "Devour privileged system-bus host failed to start";
        return 6;
    }

    const int eventLoopResult = application.exec();
    host.stop();
    if (!backend->shutdown()) {
        qCritical() << "Devour privileged agent shutdown requires recovery";
        return 7;
    }
    return eventLoopResult;
}

#endif
