#include "agent/linux/LinuxNetworkRestore.h"

#include <algorithm>
#include <array>
#include <iterator>
#include <utility>

namespace devour::agent {

std::vector<std::string> runLinuxNetworkRestoreStages(const LinuxNetworkRestoreWork& work)
{
    const auto stages = std::array{
        std::pair{LinuxNetworkRestoreStage::Agent, "service:devour-vpn-agent.service"},
        std::pair{LinuxNetworkRestoreStage::Routing, "routing:unverified"},
        std::pair{LinuxNetworkRestoreStage::JournalTable, "table:inet:devour_journal"},
        std::pair{LinuxNetworkRestoreStage::Guards, "guards:unverified"},
    };
    std::vector<std::string> debt;
    for (const auto& [stage, unverified] : stages) {
        try {
            auto remaining = work(stage);
            debt.insert(debt.end(), std::make_move_iterator(remaining.begin()),
                std::make_move_iterator(remaining.end()));
        } catch (...) {
            debt.emplace_back(unverified);
        }
    }
    return debt;
}

} // namespace devour::agent

#if defined(__linux__)

#include "agent/linux/LinuxBaselineConnectivity.h"
#include "agent/linux/LinuxHysteria2NetworkApi.h"
#include "agent/linux/LinuxNetworkOwnershipFile.h"
#include "agent/linux/LinuxNetworkRestoreNative.h"
#include "agent/linux/LinuxNftGuardRetirement.h"
#include "agent/linux/LinuxRootSealedRecordStore.h"
#include "agent/linux/LinuxSealedUserspaceRuntimeJournal.h"
#include "agent/linux/LinuxRootJournalStore.h"
#include "agent/linux/LinuxRouteNetlinkApi.h"
#include "agent/linux/LinuxTunnelInterfaceApi.h"

#include <QByteArray>
#include <QDebug>
#include <QDnsLookup>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusReply>
#include <QElapsedTimer>
#include <QFile>
#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QProcess>
#include <QSaveFile>
#include <QStringList>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <memory>
#include <optional>
#include <thread>

namespace devour::agent {
namespace {

using namespace std::chrono_literals;

constexpr char RestoreDirectory[] = "/run/devour-network-restore";
constexpr char AgentUnit[] = "devour-vpn-agent.service";
constexpr char GateDebt[] = "lock:devour-network-restore";
constexpr char AgentDebt[] = "service:devour-vpn-agent.service";
constexpr char ChildrenDebt[] = "cgroup:devour-vpn-agent.service";
constexpr char OldAgentDebt[] = "service:legacy-agent-running";
constexpr char ReplacedAgentDebt[] = "service:devour-vpn-agent-invocation-replaced";
constexpr char InvocationPath[] = "/run/devour-network-ownership/agent-invocation";
constexpr char UpgradeFence[] = "/run/systemd/system/devour-vpn-agent.service.d/90-devour-058-migration.conf";
// Earlier development plans could carry pre-0.5.8 objects.
constexpr char PlanName[] = "network-retirement-v2";
constexpr char PlanBinding[] = "devour-linux-network-retirement-v2";

class RestoreGate final {
public:
    explicit RestoreGate(const bool writer, const char* path = RestoreDirectory) noexcept
    {
        const int directory = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (directory < 0) {
            absent_ = errno == ENOENT;
            return;
        }
        struct stat status {};
        const bool trustedDirectory = fstat(directory, &status) == 0 && S_ISDIR(status.st_mode) &&
            status.st_uid == 0U && status.st_gid == 0U && (status.st_mode & 0022U) == 0U;
        if (trustedDirectory) {
            constexpr int options = O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
            descriptor_ = writer ? openat(directory, "lock", O_RDWR | O_CREAT | options, 0600)
                : openat(directory, "lock", O_RDONLY | options);
            absent_ = descriptor_ < 0 && errno == ENOENT;
        }
        close(directory);
        if (descriptor_ < 0 || fstat(descriptor_, &status) != 0 || !S_ISREG(status.st_mode) ||
            status.st_uid != 0U || status.st_gid != 0U || status.st_nlink != 1U ||
            (status.st_mode & 0777U) != 0600U) return;
        const auto deadline = std::chrono::steady_clock::now() + 100ms;
        const int lockMode = (writer ? LOCK_EX : LOCK_SH) | LOCK_NB;
        while (flock(descriptor_, lockMode) != 0) {
            busy_ = errno == EWOULDBLOCK;
            if (!writer || !busy_ || std::chrono::steady_clock::now() >= deadline) return;
            std::this_thread::sleep_for(5ms);
        }
        held_ = true;
        busy_ = false;
    }

    RestoreGate(const RestoreGate&) = delete;
    RestoreGate& operator=(const RestoreGate&) = delete;
    ~RestoreGate() { release(); }

    // A second restore must wait for the authorized holder's own receipt.
    [[nodiscard]] bool busy() const noexcept { return busy_; }
    [[nodiscard]] bool permitsStartup() const noexcept
    {
        if (absent_) return true;
        if (!held_) return false;
        struct stat status {};
        return fstat(descriptor_, &status) == 0 && status.st_size == 0;
    }

    [[nodiscard]] bool markRestore() const noexcept { return held_ && ftruncate(descriptor_, 1) == 0; }
    [[nodiscard]] bool clearRestore() const noexcept { return held_ && ftruncate(descriptor_, 0) == 0; }

    void release() noexcept
    {
        if (descriptor_ >= 0) close(std::exchange(descriptor_, -1));
        held_ = false;
    }

private:
    int descriptor_{-1};
    bool absent_{false};
    bool held_{false};
    bool busy_{false};
};

[[nodiscard]] std::optional<QByteArray> systemctl(QStringList arguments, const int timeout)
{
    QElapsedTimer elapsed;
    elapsed.start();
    QProcess process;
    process.setStandardInputFile(QProcess::nullDevice());
    process.setStandardErrorFile(QProcess::nullDevice());
    arguments = QStringList{QStringLiteral("--system"), QStringLiteral("--no-pager"),
        QStringLiteral("--no-ask-password")} + arguments;
    process.start(QStringLiteral("/usr/bin/systemctl"), arguments);
    if (!process.waitForStarted(timeout)) return std::nullopt;
    const int remaining = (std::max)(0, timeout - static_cast<int>(elapsed.elapsed()));
    if (!process.waitForFinished(remaining)) {
        process.kill();
        static_cast<void>(process.waitForFinished(250));
        return std::nullopt;
    }
    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) return std::nullopt;
    return process.readAllStandardOutput();
}

[[nodiscard]] std::optional<std::string> runRestoreNft(const QStringList& arguments,
    const std::chrono::steady_clock::time_point deadline)
{
    constexpr std::size_t MaximumInventoryBytes = 1024U * 1024U;
    const auto timeLeft = [&] {
        return static_cast<int>((std::max)(0ms,
            std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now())).count());
    };
    if (!timeLeft()) return std::nullopt;
    QProcess process;
    process.setStandardInputFile(QProcess::nullDevice());
    process.setStandardErrorFile(QProcess::nullDevice());
    const auto packagedNft = QStringLiteral("/usr/sbin/nft");
    const auto program = QFile::exists(packagedNft) ? packagedNft : QStringLiteral("/sbin/nft");
    process.start(program, arguments);
    const auto kill = [&] {
        if (process.state() == QProcess::NotRunning) return;
        process.kill();
        static_cast<void>(process.waitForFinished(250));
    };
    if (!process.waitForStarted(timeLeft())) {
        kill();
        return std::nullopt;
    }
    std::string output;
    while (true) {
        const auto data = process.readAllStandardOutput();
        const auto size = static_cast<std::size_t>(data.size());
        if (size > MaximumInventoryBytes - output.size()) {
            kill();
            return std::nullopt;
        }
        output.append(data.constData(), size);
        if (process.state() == QProcess::NotRunning) break;
        const int remaining = timeLeft();
        if (!remaining) {
            kill();
            return std::nullopt;
        }
        static_cast<void>(process.waitForReadyRead(remaining));
    }
    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) return std::nullopt;
    return output;
}

[[nodiscard]] std::optional<std::string> nftInventory(const std::chrono::steady_clock::time_point deadline)
{
    return runRestoreNft({QStringLiteral("--json"), QStringLiteral("--handle"), QStringLiteral("list"),
        QStringLiteral("ruleset"), QStringLiteral("inet")},
        (std::min)(deadline, std::chrono::steady_clock::now() + 750ms));
}

[[nodiscard]] QByteArray agentInvocationIdentity(const QByteArray& invocation)
{
    if (invocation.size() != 32 || !std::ranges::all_of(invocation, [](const char digit) {
        return (digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f');
    })) return {};
    struct stat executable {};
    if (stat("/proc/self/exe", &executable) != 0) return {};
    return invocation + ' ' + QByteArray::number(static_cast<qulonglong>(executable.st_dev)) + ' ' +
        QByteArray::number(static_cast<qulonglong>(executable.st_ino)) + '\n';
}

[[nodiscard]] bool currentAgentInvocation(const QList<QByteArray>& fields)
{
    const auto invocation = std::ranges::find_if(fields, [](const auto& field) { return field.startsWith("InvocationID="); });
    if (invocation == fields.end()) return false;
    const auto expected = agentInvocationIdentity(invocation->mid(13));
    if (expected.isEmpty()) return false;
    const int fd = open(InvocationPath, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat status {};
    std::array<char, 128> bytes{};
    const auto size = fstat(fd, &status) == 0 && S_ISREG(status.st_mode) && status.st_nlink == 1U &&
        status.st_uid == 0U && status.st_gid == 0U && (status.st_mode & 0777U) == 0600U
        ? read(fd, bytes.data(), bytes.size()) : -1;
    close(fd);
    return size == expected.size() && QByteArrayView(bytes.data(), size) == QByteArrayView(expected);
}

[[nodiscard]] std::optional<unsigned> agentBusPid()
{
    const auto bus = QDBusConnection::systemBus();
    if (!bus.isConnected()) return std::nullopt;
    auto message = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.DBus"),
        QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"),
        QStringLiteral("GetConnectionUnixProcessID"));
    message.setArguments({QStringLiteral("app.devour.client.Agent1")});
    const QDBusReply<uint> pid(bus.call(message, QDBus::Block, 1200));
    if (pid.isValid()) return pid.value();
    if (pid.error().name() == QStringLiteral("org.freedesktop.DBus.Error.NameHasNoOwner")) return 0U;
    return std::nullopt;
}

[[nodiscard]] bool safeAgentTermination(const QList<QByteArray>& fields)
{
    // Signal the agent for orderly, ownership-checked cleanup. If necessary,
    // SIGKILL retires descendants without running their own shutdown hooks.
    return fields.contains("KillMode=mixed") && fields.contains("SendSIGKILL=yes");
}

[[nodiscard]] const char* inspectAgentStopped(const QString& unit)
{
    const auto state = systemctl({QStringLiteral("show"), unit, QStringLiteral("--all"),
        QStringLiteral("--property=ActiveState,MainPID,ControlPID,KillMode,SendSIGKILL,ControlGroup")}, 1200);
    if (!state) return AgentDebt;
    const auto fields = state->split('\n');
    if ((!fields.contains("ActiveState=inactive") && !fields.contains("ActiveState=failed")) ||
        !fields.contains("MainPID=0") || !fields.contains("ControlPID=0")) return AgentDebt;
    // PID 1 may have already dropped the cgroup from the service. If it is
    // still tracking that exact cgroup, additionally prove that no descendant
    // remains in it (including tasks still exiting after SIGKILL).
    const auto group = std::ranges::find_if(fields, [](const QByteArray& field) {
        return field.startsWith("ControlGroup=");
    });
    if (group == fields.end() ||
        (*group != "ControlGroup=" && *group != "ControlGroup=/system.slice/devour-vpn-agent.service"))
        return ChildrenDebt;
    const auto path = QStringLiteral("/system.slice/devour-vpn-agent.service");
    const auto groupAbsent = [&path](const QString& root) {
        struct stat status {};
        const auto filename = QFile::encodeName(root + path);
        return lstat(filename.constData(), &status) != 0 && errno == ENOENT;
    };
    if (QFile::exists(QStringLiteral("/sys/fs/cgroup/cgroup.controllers"))) {
        QFile events(QStringLiteral("/sys/fs/cgroup") + path + QStringLiteral("/cgroup.events"));
        const bool empty = events.open(QIODevice::ReadOnly)
            ? events.readAll().split('\n').contains("populated 0") : groupAbsent(QStringLiteral("/sys/fs/cgroup"));
        return empty ? nullptr : ChildrenDebt;
    }
    QFile processes(QStringLiteral("/sys/fs/cgroup/systemd") + path + QStringLiteral("/cgroup.procs"));
    const bool empty = processes.open(QIODevice::ReadOnly)
        ? processes.readAll().trimmed().isEmpty() : groupAbsent(QStringLiteral("/sys/fs/cgroup/systemd"));
    return empty ? nullptr : ChildrenDebt;
}

struct RestoreAgentInspection {
    const char* debt{};
    QByteArray invocation;
    QByteArray mainPid;
};

[[nodiscard]] RestoreAgentInspection inspectRestoreAgent()
{
    const auto unit = QString::fromLatin1(AgentUnit);
    const auto busPid = agentBusPid();
    if (!busPid) return {ChildrenDebt};
    if (!inspectAgentStopped(unit) && *busPid == 0U) return {};
    const auto termination = systemctl({QStringLiteral("show"), unit, QStringLiteral("--all"),
        QStringLiteral("--property=KillMode,SendSIGKILL,InvocationID,MainPID,ControlGroup")}, 1200);
    if (!termination) return {ChildrenDebt};
    const auto fields = termination->split('\n');
    if (QFile::exists(QString::fromLatin1(UpgradeFence)) || !currentAgentInvocation(fields) ||
        !fields.contains("ControlGroup=/system.slice/devour-vpn-agent.service") ||
        (*busPid != 0U && !fields.contains("MainPID=" + QByteArray::number(*busPid)))) return {OldAgentDebt};
    if (!safeAgentTermination(fields)) return {ChildrenDebt};
    const auto invocation = std::ranges::find_if(fields, [](const auto& field) { return field.startsWith("InvocationID="); });
    const auto pid = std::ranges::find_if(fields, [](const auto& field) { return field.startsWith("MainPID="); });
    if (invocation == fields.end() || pid == fields.end()) return {ChildrenDebt};
    return {nullptr, *invocation, *pid};
}

template <typename Inspect, typename Stop, typename Verify>
[[nodiscard]] std::vector<std::string> stopAgentAndChildren(const RestoreAgentInspection& admitted,
    Inspect inspect, Stop stop, Verify verify)
{
    const auto current = inspect();
    if (current.debt) return {current.debt};
    if (current.invocation.isEmpty()) return {};
    if (admitted.invocation != current.invocation || admitted.mainPid != current.mainPid)
        return {ReplacedAgentDebt};
    stop();
    const auto debt = verify();
    return debt ? std::vector<std::string>{debt} : std::vector<std::string>{};
}

[[nodiscard]] std::vector<std::string> retireRuntimeRecords(const std::chrono::steady_clock::time_point deadline)
{
    constexpr std::array names{
        "wireguard-runtime-v1", "amneziawg-runtime-v1", "userspace-runtime-v2-hy2",
        "userspace-runtime-v2-openvpn", "userspace-runtime-v2-xray",
    };
    LinuxRootJournalStore store;
    std::vector<std::string> debt;
    for (const auto* name : names) {
        const auto status = std::chrono::steady_clock::now() < deadline
            ? store.remove(name, /*waitForLock=*/false) : LinuxRootJournalStoreError::StorageFailure;
        if (status != LinuxRootJournalStoreError::None && status != LinuxRootJournalStoreError::NotFound)
            debt.push_back(std::string("journal:") + name);
    }
    return debt;
}

[[nodiscard]] bool baselineProved(const std::vector<std::string>& debt)
{
    return std::ranges::all_of(debt, [](const auto& item) { return item.starts_with("preserved:"); });
}

struct NetworkRetirementPlan {
    LinuxRoutingRetirementPlan routing;
    LinuxNftRetirementPlan nft;
    bool recordsVerified{true};
    bool nftVerified{};
};

[[nodiscard]] std::vector<LinuxWireGuardNetworkPlan> readRuntimeNetworkPolicies(const profile::SecretBytes& key,
    bool& verified)
{
    std::vector<LinuxWireGuardNetworkPlan> policies;
    const auto store = std::make_shared<LinuxRootSealedRecordStore>(false);
    const auto copyKey = [&] { return profile::SecretBytes(std::vector<std::uint8_t>(key.bytes().begin(), key.bytes().end())); };
    for (const bool amnezia : {false, true}) {
        LinuxSealedWireGuardRuntimeJournal journal(store, copyKey(),
            amnezia ? "amneziawg-runtime-v1" : "wireguard-runtime-v1",
            amnezia ? "devour-linux-amneziawg-runtime-v1" : "devour-linux-wireguard-runtime-v1");
        auto loaded = journal.load();
        if (!loaded.loaded()) {
            verified &= loaded.error == LinuxWireGuardRuntimeJournalError::NotFound;
            continue;
        }
        for (auto& record : loaded.records) {
            const auto& name = record.plan.interfaceName;
            if ((amnezia ? name == "rbaw0" : isCanonicalLinuxWireGuardInterfaceName(name)) &&
                record.phase >= LinuxWireGuardRuntimePhase::InterfaceCreated &&
                record.phase != LinuxWireGuardRuntimePhase::ProtectedIdle) {
                policies.push_back(std::move(record.plan));
            }
        }
    }
    for (const auto* id : {"hy2", "openvpn", "xray"}) {
        LinuxSealedUserspaceRuntimeJournal journal(store, copyKey(), id);
        const auto loaded = journal.load();
        if (!loaded.loaded()) {
            verified &= loaded.error == LinuxUserspaceRuntimeJournalError::NotFound;
            continue;
        }
        const std::string_view engine(id);
        for (const auto& record : loaded.records) {
            const auto& plan = record.plan;
            const auto earliest = engine == "hy2" ? LinuxUserspaceRuntimePhase::GuardInstalled :
                LinuxUserspaceRuntimePhase::ProcessStarted;
            if (record.phase < earliest ||
                record.phase == LinuxUserspaceRuntimePhase::ProtectedIdle) continue;
            if (engine == "hy2" && isValidLinuxHysteria2NetworkPlan(plan)) {
                LinuxWireGuardNetworkPlan saved{};
                saved.interfaceName = plan.interfaceName;
                saved.interfaceAddresses.assign(LinuxHysteria2TunnelAddresses.begin(), LinuxHysteria2TunnelAddresses.end());
                const auto dns = linuxHysteria2DnsServers();
                saved.dnsServers.assign(dns.begin(), dns.end());
                saved.routes = {{.address = {.family = WireGuardAddressFamily::Ipv4}}};
                policies.push_back(std::move(saved));
            } else if (engine == "xray" && plan.interfaceName == "rbxr0") {
                LinuxWireGuardNetworkPlan saved{};
                saved.interfaceName = plan.interfaceName;
                saved.firewallMark = 0x00525801U;
                saved.routingTable = 51801U;
                saved.routes = {{.address = {.family = WireGuardAddressFamily::Ipv4}},
                    {.address = {.family = WireGuardAddressFamily::Ipv6}}};
                saved.interfaceAddresses = {{.address = {.family = WireGuardAddressFamily::Ipv4, .bytes = {100, 100, 100, 105}},
                    .prefixLength = 30U}, {.address = {.family = WireGuardAddressFamily::Ipv6,
                    .bytes = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf5}},
                    .prefixLength = 126U}};
                saved.dnsServers = {{.family = WireGuardAddressFamily::Ipv4, .bytes = {1, 1, 1, 1}},
                    {.family = WireGuardAddressFamily::Ipv6,
                    .bytes = {0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11}}};
                policies.push_back(std::move(saved));
            } else if (engine == "openvpn" && plan.interfaceName == "rbov0" && plan.directMark == 0U) {
                LinuxWireGuardNetworkPlan saved{};
                saved.interfaceName = plan.interfaceName;
                saved.firewallMark = 51803U;
                saved.routingTable = 51803U;
                saved.routes = {{.address = {.family = WireGuardAddressFamily::Ipv4}}};
                saved.dnsServers = {{.family = WireGuardAddressFamily::Ipv4, .bytes = {1, 1, 1, 1}}};
                policies.push_back(std::move(saved));
            }
        }
    }
    return policies;
}

[[nodiscard]] std::string retirementNamespace()
{
    QFile boot(QStringLiteral("/proc/sys/kernel/random/boot_id"));
    struct stat netns {};
    if (!boot.open(QIODevice::ReadOnly) || stat("/proc/self/ns/net", &netns) != 0) return {};
    const auto id = boot.read(38).trimmed();
    if (id.size() != 36) return {};
    return id.toStdString() + ':' + std::to_string(netns.st_ino);
}

[[nodiscard]] std::vector<std::uint8_t> encodeRetirement(const std::string& origin, const NetworkRetirementPlan& plan)
{
    using Json = LinuxNftJson;
    Json routes = Json::array(), links = Json::array(), nft = Json::array(), policies = Json::array();
    for (const auto& bytes : plan.routing.objects) routes.push_back(Json::binary(bytes));
    for (const auto& link : plan.routing.links) links.push_back({link.name, link.kind, link.alias, link.index});
    for (const auto& table : plan.nft) {
        Json objects = Json::array();
        for (const auto& object : table.objects) objects.push_back({object.chain, object.handle, object.rule, object.shape});
        nft.push_back({table.name, table.handle, table.whole, objects});
    }
    for (const auto& policy : plan.routing.linkPolicies) {
        Json addresses = Json::array(), dns = Json::array();
        for (const auto& prefix : policy.addresses) addresses.push_back({prefix.address.family,
            prefix.address.bytes, prefix.prefixLength});
        for (const auto& server : policy.dns) dns.push_back({server.family, server.bytes});
        policies.push_back({policy.index, addresses, dns, policy.defaultDns, policy.engineManagedAddresses});
    }
    return Json::to_cbor(Json::array({origin, routes, links, nft, plan.recordsVerified, policies, plan.nftVerified}));
}

[[nodiscard]] NetworkRetirementPlan decodeRetirement(const LinuxNftJson& saved)
{
    NetworkRetirementPlan plan;
    for (const auto& bytes : saved.at(1)) plan.routing.objects.push_back(bytes.get_binary());
    for (const auto& link : saved.at(2)) {
        plan.routing.links.push_back({link.at(0).get<std::string>(), link.at(1).get<std::string>(),
            link.at(2).get<std::string>(), link.at(3).get<unsigned>()});
    }
    for (const auto& table : saved.at(3)) {
        LinuxNftRetirementTable entry{table.at(0).get<std::string>(), table.at(1).get<std::uint64_t>(),
            {}, table.at(2).get<bool>()};
        for (const auto& object : table.at(3)) entry.objects.push_back({object.at(0).get<std::string>(),
            object.at(1).get<std::uint64_t>(), object.at(2).get<bool>(), object.at(3).get<std::string>()});
        plan.nft.push_back(std::move(entry));
    }
    plan.recordsVerified = saved.at(4).get<bool>();
    plan.nftVerified = saved.at(6).get<bool>();
    const auto address = [](const auto& value) -> WireGuardIpAddress {
        return {value.at(0).template get<WireGuardAddressFamily>(),
            value.at(1).template get<std::array<std::uint8_t, 16>>()};
    };
    for (const auto& encoded : saved.at(5)) {
        LinuxRetirementLinkPolicy policy{encoded.at(0).get<unsigned>(), {}, {}, encoded.at(3).get<bool>()};
        if (encoded.size() > 4U) policy.engineManagedAddresses = encoded.at(4).get<bool>();
        for (const auto& prefix : encoded.at(1)) policy.addresses.push_back({address(prefix), prefix.at(2).get<std::uint8_t>()});
        for (const auto& server : encoded.at(2)) policy.dns.push_back(address(server));
        plan.routing.linkPolicies.push_back(std::move(policy));
    }
    return plan;
}

struct PreparedRetirement {
    NetworkRetirementPlan plan;
    bool routingCaptured{};
    bool saved{};
};

[[nodiscard]] std::optional<NetworkRetirementPlan> reusableRetirement(
    const LinuxNftJson& saved, const std::string& origin)
{
    if (saved.at(0) != origin) return std::nullopt;
    auto plan = decodeRetirement(saved);
    if (!plan.recordsVerified || !plan.nftVerified) return std::nullopt;
    // Older retirement snapshots could carry synthetic Hysteria addresses.
    // Read the sealed runtime policy again before assigning that ownership.
    if (std::ranges::any_of(plan.routing.links, [](const auto& link) { return link.name == "DevourHy2"; }) &&
        std::ranges::any_of(saved.at(5), [](const auto& policy) { return policy.size() < 5U; })) return std::nullopt;
    return plan;
}

[[nodiscard]] PreparedRetirement prepareRetirement() try
{
    using Clock = std::chrono::steady_clock;
    LinuxRootJournalStore store;
    const auto key = store.loadOrCreateKey(false);
    const auto origin = retirementNamespace();
    const auto existing = store.load(PlanName, false);
    if (key.loaded() && !origin.empty() && existing.loaded()) {
        try {
            const auto opened = openLinuxJournalRecord(key.key, PlanBinding, existing.record);
            if (opened.opened()) {
                const auto bytes = opened.plaintext->bytes();
                const auto saved = LinuxNftJson::from_cbor(bytes.begin(), bytes.end());
                // A repaired record or resumed inventory may change the
                // plan. Keep only fully verified snapshots across attempts.
                if (auto plan = reusableRetirement(saved, origin)) return {std::move(*plan), true, true};
            }
        } catch (...) {
            // Rebuild from the still available boot-local creation receipts.
        }
    }

    PreparedRetirement result;
    try {
        result.plan.recordsVerified = key.loaded();
        const auto policies = key.loaded() ? readRuntimeNetworkPolicies(key.key, result.plan.recordsVerified)
                                            : std::vector<LinuxWireGuardNetworkPlan>{};
        if (auto routing = captureLinuxRoutingRetirement(Clock::now() + 2s, policies)) {
            result.plan.routing = std::move(*routing);
            result.routingCaptured = true;
        }
        const auto deadline = Clock::now() + 2s;
        const auto before = linuxNftGeneration((std::min)(deadline, Clock::now() + 250ms));
        const auto json = nftInventory(deadline);
        if (before && json && linuxNftGeneration((std::min)(deadline, Clock::now() + 250ms)) == before) {
            if (auto nft = captureLinuxNftKernelRetirement(*json, deadline)) {
                result.plan.nft = std::move(*nft);
                result.plan.nftVerified = true;
            }
        }
        if (key.loaded() && !origin.empty() && result.routingCaptured) {
            const auto sealed = sealLinuxJournalRecord(key.key, PlanBinding,
                profile::SecretBytes(encodeRetirement(origin, result.plan)));
            result.saved = sealed.sealed() && store.save(PlanName, sealed.record, false) == LinuxRootJournalStoreError::None;
        }
    } catch (...) {
        // The guard retirement stage still has its boot-local receipts.
    }
    return result;
} catch (...) { return {}; }

[[nodiscard]] std::vector<std::string> executeRetirement(const PreparedRetirement& prepared,
    const LinuxNetworkRestoreWork& work)
{
    auto debt = runLinuxNetworkRestoreStages([&](const LinuxNetworkRestoreStage stage) {
        if (stage == LinuxNetworkRestoreStage::Routing && !prepared.routingCaptured)
            return std::vector<std::string>{"routing:inventory-unverified"};
        return work(stage);
    });
    if (!prepared.plan.recordsVerified) debt.emplace_back("journal:runtime-record-unverified");
    if (!prepared.saved) debt.emplace_back("retirement-plan:storage-unavailable");
    return debt;
}

[[nodiscard]] std::vector<std::string> executeRetirement(const PreparedRetirement& prepared)
{
    const auto& plan = prepared.plan;
    return executeRetirement(prepared, [&](const LinuxNetworkRestoreStage stage) {
        const auto now = std::chrono::steady_clock::now();
        const auto* nft = plan.nftVerified ? &plan.nft : nullptr;
        switch (stage) {
        case LinuxNetworkRestoreStage::Agent: return std::vector<std::string>{};
        case LinuxNetworkRestoreStage::Routing:
            return applyLinuxRoutingRetirement(now + 8s, plan.routing,
                [](const auto& link, const auto* policy, const auto deadline) -> std::optional<bool> {
                    bool foreignDns = false;
                    if (!revertLinuxRestoreLinkDns(link, policy, deadline, &foreignDns)) return std::nullopt;
                    return !foreignDns;
                });
        case LinuxNetworkRestoreStage::JournalTable:
            return retireLinuxNftWithKernel(LinuxNftablesJournalTable, [&] { return nftInventory(now + 2s); }, now + 2s, nft);
        case LinuxNetworkRestoreStage::Guards:
            return retireLinuxNftWithKernel({}, [&] { return nftInventory(now + 6s); }, now + 6s, nft);
        }
        return std::vector<std::string>{"cleanup:unverified"};
    });
}

// Check Linux policy routing, including rules ahead of the main table. The
// fibmatch lookup answers which route won, rather than merely listing defaults.
[[nodiscard]] int probeTimeLeft(const std::chrono::steady_clock::time_point deadline, const int limit)
{
    const auto time = std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
    return static_cast<int>(std::clamp<std::int64_t>(time.count(), 0, limit));
}

[[nodiscard]] std::optional<QByteArray> runRouteProbe(const QStringList& arguments, QByteArray& error,
    const std::chrono::steady_clock::time_point deadline)
{
    const auto timeout = probeTimeLeft(deadline, 400);
    if (timeout == 0) return std::nullopt;
    QProcess ip;
    ip.setStandardInputFile(QProcess::nullDevice());
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.insert(QStringLiteral("LC_ALL"), QStringLiteral("C"));
    ip.setProcessEnvironment(environment);
    const auto program = QFile::exists(QStringLiteral("/usr/sbin/ip"))
        ? QStringLiteral("/usr/sbin/ip") : QStringLiteral("/sbin/ip");
    ip.start(program, arguments);
    if (!ip.waitForFinished(timeout)) {
        ip.kill();
        ip.waitForFinished(100);
        return std::nullopt;
    }
    error = ip.readAllStandardError();
    if (ip.exitStatus() != QProcess::NormalExit || ip.exitCode() != 0) return std::nullopt;
    return ip.readAllStandardOutput();
}

template <typename Run>
[[nodiscard]] bool verifyUnderlayRoute(const QString& family, const QString& destination,
    bool& available, const bool requireDefault, Run run, QStringList* devices = nullptr,
    const QStringList& allowedDevices = {})
{
    QByteArray error;
    const auto output = run({QStringLiteral("-N"), QStringLiteral("-j"), family,
        QStringLiteral("route"), QStringLiteral("get"), QStringLiteral("fibmatch"), destination}, error);
    if (!output) {
        if (!requireDefault || !error.contains("Network is unreachable")) return false;
        const auto defaults = run({QStringLiteral("-N"), QStringLiteral("-j"), family,
            QStringLiteral("route"), QStringLiteral("show"), QStringLiteral("table"),
            QStringLiteral("all"), QStringLiteral("default")}, error);
        if (!defaults) return false;
        const auto routes = LinuxNftJson::parse(defaults->constData(), defaults->constData() + defaults->size(), nullptr, false);
        return routes.is_array() && routes.empty();
    }
    const auto routes = LinuxNftJson::parse(output->constData(), output->constData() + output->size(), nullptr, false);
    if (!routes.is_array() || routes.size() != 1U) return false;
    const auto& route = routes.front();
    if (!route.is_object() || (requireDefault && route.value("dst", "") != "default") || route.value("type", "unicast") != "unicast")
        return false;
    if (const auto table = route.find("table"); table != route.end()) {
        for (const auto* owned : {"51801", "51802", "51803", "51804", "51820"}) {
            if (*table == owned || *table == std::stoi(owned)) return false;
        }
    }
    QStringList selectedDevices;
    const auto underlay = [&](const auto& leg) {
        if (!leg.is_object()) return false;
        const auto device = leg.value("dev", "");
        const auto flags = leg.find("flags");
        const bool down = flags != leg.end() && flags->is_array() && std::ranges::any_of(*flags, [](const auto& flag) {
            return flag == "linkdown" || flag == "dead";
        });
        if (down || device.empty() || device == "lo" || !expectedLinuxTunnelLinkKind(device).empty()) return false;
        const auto name = QString::fromStdString(device);
        if (!allowedDevices.empty() && !allowedDevices.contains(name)) return false;
        if (devices && !selectedDevices.contains(name)) selectedDevices.push_back(name);
        return true;
    };
    const auto hops = route.find("nexthops");
    available = hops == route.end() ? underlay(route)
        : hops->is_array() && !hops->empty() && std::ranges::all_of(*hops, underlay);
    if (available && devices) *devices = std::move(selectedDevices);
    return available;
}

[[nodiscard]] std::optional<QByteArray> readProbeConfig(const QString& fileName)
{
    QFile file(fileName);
    if (!file.exists()) return QByteArray{};
    if (!file.open(QIODevice::ReadOnly)) return std::nullopt;
    constexpr qint64 limit = 8192;
    auto contents = file.read(limit + 1);
    if (file.error() != QFileDevice::NoError || contents.size() > limit) return std::nullopt;
    return contents;
}

[[nodiscard]] QList<QUrl> httpsProbeTargets(const QByteArray& config)
{
    QList<QUrl> targets;
    for (const auto& line : config.split('\n')) {
        auto target = QUrl::fromEncoded(line.trimmed(), QUrl::StrictMode);
        auto host = target.host().toLower();
        if (host.endsWith(u'.')) host.chop(1);
        if (!target.isValid() || target.scheme() != QStringLiteral("https") ||
            host.isEmpty() || !target.userInfo().isEmpty() || target.hasFragment() ||
            !QHostAddress(host).isNull() ||
            std::ranges::any_of(targets, [&](const auto& item) { return item.host() == host; })) continue;
        target.setHost(host);
        targets.push_back(target);
        if (targets.size() == 8) break;
    }
    return targets;
}

[[nodiscard]] QList<QHostAddress> configuredNameservers(const QByteArray& config)
{
    QList<QHostAddress> nameservers;
    for (const auto& line : config.split('\n')) {
        const auto fields = line.simplified().split(' ');
        if (fields.size() < 2 || fields[0] != "nameserver") continue;
        const QHostAddress address(QString::fromLatin1(fields[1]));
        if (!address.isNull() && !nameservers.contains(address)) nameservers.push_back(address);
    }
    return nameservers;
}

template <typename Probe>
void waitForProbes(const QList<Probe*>& probes, const int timeout)
{
    const auto inFlight = [](const auto* probe) { return !probe->isFinished(); };
    if (timeout <= 0 || std::ranges::none_of(probes, inFlight)) return;
    QEventLoop loop;
    for (const auto* probe : probes) {
        QObject::connect(probe, &Probe::finished, &loop, [&] {
            if (std::ranges::none_of(probes, inFlight)) loop.quit();
        });
    }
    QTimer::singleShot(timeout, &loop, &QEventLoop::quit);
    loop.exec();
}

[[nodiscard]] bool dnsResponse(const QDnsLookup& lookup)
{
    return lookup.isFinished() && lookup.error() == QDnsLookup::NoError &&
        !lookup.hostAddressRecords().empty();
}

struct BaselineRouteSelectors {
    QString family;
    QStringList destinations;
};

const std::array BaselineSelectors{
    BaselineRouteSelectors{QStringLiteral("-4"), {QStringLiteral("203.0.113.1"), QStringLiteral("198.51.100.1")}},
    BaselineRouteSelectors{QStringLiteral("-6"), {QStringLiteral("2001:db8:ffff::1"), QStringLiteral("3fff:ffff::1")}},
};

[[nodiscard]] LinuxBaselineFamilies captureBaselineFamilies(const std::chrono::steady_clock::time_point deadline,
    std::array<QStringList, 2>* devices = nullptr)
{
    LinuxBaselineFamilies families;
    families.fill(LinuxBaselineRoute::Unverified);
    for (std::size_t i = 0; i < families.size(); ++i) {
        const auto& selector = BaselineSelectors[i];
        for (const auto& address : selector.destinations) {
            bool available = false;
            if (!verifyUnderlayRoute(selector.family, address, available, true, [&](const QStringList& args, QByteArray& error) {
                    return runRouteProbe(args, error, deadline);
                }, devices ? &(*devices)[i] : nullptr)) continue;
            families[i] = available ? LinuxBaselineRoute::Underlay : LinuxBaselineRoute::Unconfigured;
            break;
        }
    }
    return families;
}

[[nodiscard]] std::string baselineReceiptName()
{
    auto prefix = linux_ownership_detail::receiptPrefix("baseline-families");
    if (!prefix.empty()) prefix += "v1";
    return prefix;
}

[[nodiscard]] std::optional<LinuxBaselineFamilies> recordedBaselineFamilies()
{
    using namespace linux_ownership_detail;
    const auto name = baselineReceiptName();
    const auto directory = receiptDirectory();
    if (name.empty() || !trustedReceipt(directory.get(), true)) return std::nullopt;
    const ReceiptDescriptor file(openat(directory.get(), name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    if (!trustedReceipt(file.get(), false)) return std::nullopt;
    std::array<char, 3U> bytes{};
    if (read(file.get(), bytes.data(), bytes.size()) != 2) return std::nullopt;
    const std::string_view flags(bytes.data(), 2U);
    if (flags.find_first_not_of("012") != flags.npos) return std::nullopt;
    return LinuxBaselineFamilies{static_cast<LinuxBaselineRoute>(flags[0] - '0'),
        static_cast<LinuxBaselineRoute>(flags[1] - '0')};
}

[[nodiscard]] bool persistBaselineFamilies(const LinuxBaselineFamilies& families)
{
    using namespace linux_ownership_detail;
    const auto name = baselineReceiptName();
    const auto directory = receiptDirectory();
    if (name.empty() || !trustedReceipt(directory.get(), true)) return false;
    const ReceiptDescriptor current(openat(directory.get(), name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    if (current.get() < 0 ? errno != ENOENT : !trustedReceipt(current.get(), false)) return false;
    const auto path = QStringLiteral("/proc/self/fd/%1/").arg(directory.get()) + QString::fromStdString(name);
    QByteArray flags;
    for (const auto route : families) flags += static_cast<char>('0' + static_cast<int>(route));
    QSaveFile file(path);
    return file.open(QIODevice::WriteOnly) && file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner) &&
        file.write(flags) == flags.size() && file.commit() && fsync(directory.get()) == 0;
}

[[nodiscard]] std::vector<std::string> verifyBaseline(const std::chrono::steady_clock::time_point deadline,
    const QList<QUrl>& targets, const QList<QHostAddress>& nameservers, const LinuxBaselineFamilies& expected)
{
    struct Family {
        QAbstractSocket::NetworkLayerProtocol protocol;
        QString ipOption;
        const char* name;
        LinuxBaselineFamilyEvidence evidence;
        QList<QDnsLookup*> resolvers;
        QList<QNetworkReply*> https;
    };
    std::array families{
        Family{QAbstractSocket::IPv4Protocol, BaselineSelectors[0].family, "ipv4", {}, {}, {}},
        Family{QAbstractSocket::IPv6Protocol, BaselineSelectors[1].family, "ipv6", {}, {}, {}},
    };
    const auto routeProbe = [&](const QStringList& arguments, QByteArray& error) {
        return runRouteProbe(arguments, error, deadline);
    };
    std::array<QStringList, 2> defaultDevices;
    const auto observed = captureBaselineFamilies(deadline, &defaultDevices);
    for (std::size_t i = 0; i < families.size(); ++i)
        families[i].evidence.route = linuxBaselineRouteAfterTeardown(expected[i], observed[i]);
    const auto routed = [&](const Family& family, QHostAddress address, const QString& protocol, const int port,
                            const QStringList& devices = {}) {
        if (address.protocol() != family.protocol || address.isLoopback() || address.isMulticast()) return false;
        const auto scope = address.scopeId();
        address.setScopeId({});
        bool available = false;
        return verifyUnderlayRoute(family.ipOption, address.toString(), available, false,
            [&](QStringList arguments, QByteArray& error) {
                if (port > 0)
                    arguments << QStringLiteral("ipproto") << protocol << QStringLiteral("dport") << QString::number(port);
                if (!scope.isEmpty()) arguments << QStringLiteral("oif") << scope;
                return routeProbe(arguments, error);
            }, nullptr, devices);
    };

    using Lookup = std::unique_ptr<QDnsLookup>;
    struct TargetLookups {
        QUrl target;
        std::array<Lookup, 2> names;
    };
    std::vector<TargetLookups> queries;
    std::vector<Lookup> direct;
    QList<QDnsLookup*> dns;
    const auto systemTargets = targets.empty() ? QList<QUrl>{QUrl{}} : targets;
    const auto baselineName = QStringLiteral("iana.org.");
    for (const auto& target : systemTargets) {
        queries.push_back({target, {}});
        for (std::size_t i = 0; i < families.size(); ++i) {
            if (families[i].evidence.route != LinuxBaselineRoute::Underlay) continue;
            auto& lookup = queries.back().names[i];
            lookup = std::make_unique<QDnsLookup>(i == 0 ? QDnsLookup::A : QDnsLookup::AAAA,
                targets.empty() ? baselineName : target.host() + u'.');
            dns.push_back(lookup.get());
            lookup->lookup();
        }
    }
    for (std::size_t i = 0; i < families.size(); ++i) {
        auto& family = families[i];
        if (family.evidence.route != LinuxBaselineRoute::Underlay) continue;
        family.evidence.httpsConfigured = !targets.empty();
        if (!targets.empty()) continue;
        for (const auto& address : nameservers) {
            if (!routed(family, address, QStringLiteral("udp"), 53, defaultDevices[i])) continue;
            auto& lookup = direct.emplace_back(std::make_unique<QDnsLookup>(
                i == 0 ? QDnsLookup::A : QDnsLookup::AAAA, baselineName, address));
            family.resolvers.push_back(lookup.get());
            dns.push_back(lookup.get());
            lookup->lookup();
            if (family.resolvers.size() == 3) break;
        }
    }
    waitForProbes(dns, probeTimeLeft(deadline, 1400));
    for (std::size_t i = 0; i < families.size(); ++i) {
        auto& family = families[i];
        family.evidence.systemDnsResponded = std::ranges::any_of(queries, [&](const auto& query) {
            return query.names[i] && dnsResponse(*query.names[i]);
        });
        if (targets.empty() && family.evidence.systemDnsResponded) {
            // A reply over the other family can contain a cached address. Require
            // resolver traffic on this family and a route for the system answer.
            const auto& records = queries.front().names[i]->hostAddressRecords();
            const bool answerRouted = std::ranges::any_of(records, [&](const auto& record) {
                return routed(family, record.value(), {}, 0);
            });
            family.evidence.familyDnsResponded = answerRouted &&
                std::ranges::any_of(family.resolvers, [](const auto* lookup) { return dnsResponse(*lookup); });
        }
    }
    for (auto* lookup : dns) if (!lookup->isFinished()) lookup->abort();

    std::vector<std::unique_ptr<QNetworkAccessManager>> connections;
    QList<QNetworkReply*> https;
    for (const auto& query : queries) {
        if (targets.empty()) break;
        for (std::size_t i = 0; i < families.size(); ++i) {
            auto& family = families[i];
            const auto& lookup = query.names[i];
            if (!lookup || !dnsResponse(*lookup)) continue;
            const auto destination = lookup->hostAddressRecords();
            const auto& target = query.target;
            const auto port = target.port(443);
            const auto host = QUrl::toAce(target.host());
            qsizetype tried = 0;
            for (const auto& record : destination) {
                if (++tried > 2 || probeTimeLeft(deadline, 1) == 0) break;
                const auto address = record.value();
                if (!routed(family, address, QStringLiteral("tcp"), port)) continue;
                auto numericTarget = target;
                numericTarget.setHost(address.toString());
                QNetworkRequest request(numericTarget);
                request.setPeerVerifyName(QString::fromLatin1(host));
                request.setRawHeader("Host", target.port() < 0 ? host : host + ':' + QByteArray::number(port));
                request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
                // A numeric IP can serve multiple names. Keep the TLS
                // connection bound to this request's original authority.
                auto& manager = connections.emplace_back(std::make_unique<QNetworkAccessManager>());
                manager->setProxy(QNetworkProxy::NoProxy);
                auto* reply = manager->head(request);
                https.push_back(reply);
                family.https.push_back(reply);
            }
        }
    }
    waitForProbes(https, probeTimeLeft(deadline, 1700));

    std::vector<std::string> debt;
    bool configured = false;
    for (auto& family : families) {
        family.evidence.httpsResponded = std::ranges::any_of(family.https, [](const auto* reply) {
            return reply->isFinished() && reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).isValid();
        });
        const auto verdict = linuxBaselineFamilyVerdict(family.evidence);
        if (verdict == LinuxBaselineFamilyVerdict::Unconfigured) continue;
        configured = true;
        const std::string prefix = std::string("baseline:") + family.name;
        switch (verdict) {
        case LinuxBaselineFamilyVerdict::ProbeTargetUnreachable:
            debt.push_back(prefix + ":https-unverified");
            break;
        case LinuxBaselineFamilyVerdict::UnderlayUnverified:
            debt.push_back(prefix + ":underlay-unverified");
            break;
        case LinuxBaselineFamilyVerdict::SystemDnsUnverified:
            debt.push_back(prefix + ":dns-unverified");
            break;
        case LinuxBaselineFamilyVerdict::FamilyReachabilityUnverified:
            debt.push_back(prefix + ":reachability-unverified");
            break;
        case LinuxBaselineFamilyVerdict::Effective:
        case LinuxBaselineFamilyVerdict::Unconfigured:
            break;
        }
    }
    for (auto* reply : https) if (!reply->isFinished()) reply->abort();
    if (!configured) debt.emplace_back("baseline:underlay:unavailable");
    return debt;
}

void finishRetirement(std::vector<std::string>& debt, const std::chrono::steady_clock::time_point deadline,
    const RestoreGate* gate = nullptr)
{
    auto records = retireRuntimeRecords(deadline);
    debt.insert(debt.end(), std::make_move_iterator(records.begin()), std::make_move_iterator(records.end()));
    if (baselineProved(debt) && LinuxRootJournalStore().remove(PlanName, false) != LinuxRootJournalStoreError::None)
        debt.emplace_back("retirement-plan:remove");
    if (baselineProved(debt) && recordedBaselineFamilies() && !forgetLinuxBaselineNetwork())
        debt.emplace_back("baseline:snapshot-retirement-unverified");
    if (baselineProved(debt) && gate && !gate->clearRestore()) debt.emplace_back(GateDebt);
}

template <typename Check, typename Finish>
[[nodiscard]] bool completeNetworkRetirement(std::vector<std::string>& debt, Check check, Finish finish)
{
    auto baseline = check();
    if (baselineProved(debt)) finish();
    const bool admissionOpen = baselineProved(debt);
    if (!baseline.empty()) debt.emplace_back("baseline:network-check-inconclusive");
    debt.insert(debt.end(), std::make_move_iterator(baseline.begin()), std::make_move_iterator(baseline.end()));
    return admissionOpen;
}

} // namespace

bool retireLinuxStartupGuards()
{
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    // Startup has already retired all adapter and route state. A current
    // idle guard can survive package removal without its runtime record.
    return linuxNftRetirementComplete(
        retireLinuxNftWithKernel({}, [&] { return nftInventory(deadline - 500ms); }, deadline));
}

bool recordLinuxAgentInvocation()
{
    const auto invocation = qgetenv("INVOCATION_ID");
    if (invocation.isEmpty()) return true;
    const auto identity = agentInvocationIdentity(invocation);
    if (identity.isEmpty()) return false;
    QSaveFile marker(QString::fromLatin1(InvocationPath));
    return marker.open(QIODevice::WriteOnly) &&
        marker.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner) &&
        marker.write(identity) == identity.size() && marker.commit();
}

bool linuxNetworkRestoreAllowsAgentStart() noexcept
{
    RestoreGate gate(false);
    return gate.permitsStartup();
}

bool linuxPackageHandoffAllowsConnect() noexcept
{
    struct stat status {};
    return lstat(UpgradeFence, &status) != 0 && errno == ENOENT;
}

bool rememberLinuxBaselineNetwork(const std::chrono::steady_clock::time_point deadline) try
{
    if (recordedBaselineFamilies()) return true;
    return persistBaselineFamilies(captureBaselineFamilies(deadline));
} catch (...) { return false; }

bool recordLinuxPreConnectBaseline(const std::chrono::steady_clock::time_point deadline) try
{
    return persistBaselineFamilies(captureBaselineFamilies(deadline));
} catch (...) { return false; }

bool forgetLinuxBaselineNetwork() try
{
    return linux_ownership_detail::forgetReceipt(baselineReceiptName());
} catch (...) { return false; }

static std::vector<std::string> verifyRecordedBaseline(const std::chrono::steady_clock::time_point deadline,
    const LinuxBaselineFamilies& expected) try
{
    const auto config = readProbeConfig(QStringLiteral("/etc/devour/network-probes.conf"));
    if (!config) return {"baseline:probe-configuration-unverified"};
    const auto targets = httpsProbeTargets(*config);
    auto nameservers = configuredNameservers(readProbeConfig(QStringLiteral("/etc/resolv.conf")).value_or(QByteArray{}));
    if (std::ranges::any_of(nameservers, [](const auto& server) { return server.isLoopback(); })) {
        const auto upstream = configuredNameservers(
            readProbeConfig(QStringLiteral("/run/systemd/resolve/resolv.conf")).value_or(QByteArray{}));
        for (const auto& server : upstream)
            if (!nameservers.contains(server)) nameservers.push_back(server);
    }
    return verifyBaseline(deadline, targets, nameservers, expected);
} catch (...) {
    return {"baseline:unverified"};
}

template <typename Verify>
static std::vector<std::string> retryBaseline(const std::chrono::steady_clock::time_point deadline, Verify verify)
{
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return {"baseline:deadline-unverified"};
    auto first = verify(now + (deadline - now) / 2);
    if (first.empty() || std::chrono::steady_clock::now() >= deadline) return first;
    return verify(deadline);
}

std::vector<std::string> verifyLinuxBaselineNetwork(const std::chrono::steady_clock::time_point deadline)
{
    const auto recorded = recordedBaselineFamilies();
    if (!recorded) return {"baseline:pre-connect-snapshot-unavailable"};
    return retryBaseline(deadline, [&](const auto attempt) { return verifyRecordedBaseline(attempt, *recorded); });
}

std::vector<std::string> restoreLinuxNetwork()
{
    if (geteuid() != 0U) return {AgentDebt};
    RestoreGate gate(true);
    if (gate.busy()) return {GateDebt};
    // The old instance may still be serving the original bus. Refuse before
    // taking ownership of runtime state or making any service mutation.
    const auto admitted = inspectRestoreAgent();
    if (admitted.debt) return {admitted.debt};
    const bool admissionWasOpen = gate.permitsStartup();
    if (!gate.markRestore()) return {GateDebt};
    const auto beforeStop = recordedBaselineFamilies();
    // When no snapshot exists, an older or never-connected agent needs a
    // pre-teardown observation. An obscured family still requires proof.
    const auto fallback = beforeStop ? *beforeStop : captureBaselineFamilies(std::chrono::steady_clock::now() + 1s);
    // Close admission before stopping. An already admitted request may be
    // in native code. Snapshot only after its entire cgroup has retired.
    const auto unit = QString::fromLatin1(AgentUnit);
    auto debt = stopAgentAndChildren(admitted, inspectRestoreAgent, [&] {
        // PID 1 owns escalation for this stop job. StopUnit still addresses
        // a unit name and cannot compare the invocation at job submission.
        static_cast<void>(systemctl({QStringLiteral("stop"), unit}, 18000));
    }, [&]() -> const char* {
        if (const auto remaining = inspectAgentStopped(unit)) return remaining;
        const auto busPid = agentBusPid();
        return busPid && *busPid == 0U ? nullptr : ChildrenDebt;
    });
    bool admissionOpen = false;
    if (debt.empty()) {
        // An admission that started just before the fence can finish recording
        // its pre-connect baseline while the old process is retiring.
        const auto recorded = recordedBaselineFamilies();
        const auto& expected = recorded ? *recorded : fallback;
        if (!recorded && !persistBaselineFamilies(expected))
            qWarning("Devour Restore could not save the pre-teardown baseline snapshot");
        debt = executeRetirement(prepareRetirement());
        admissionOpen = completeNetworkRetirement(debt, [&] {
            return retryBaseline(std::chrono::steady_clock::now() + 4s,
                [&](const auto attempt) { return verifyRecordedBaseline(attempt, expected); });
        }, [&] { finishRetirement(debt, std::chrono::steady_clock::now() + 1s, &gate); });
    } else if (admissionWasOpen && (std::ranges::find(debt, OldAgentDebt) != debt.end() ||
                   std::ranges::find(debt, ReplacedAgentDebt) != debt.end())) {
        static_cast<void>(gate.clearRestore());
    }
    gate.release();
    if (admissionOpen) {
        static_cast<void>(systemctl({QStringLiteral("reset-failed"), unit}, 1500));
        if (!systemctl({QStringLiteral("--no-block"), QStringLiteral("start"), unit}, 1500))
            qWarning("Devour network retirement completed but the privileged agent did not queue a start");
    }
    std::ranges::sort(debt);
    debt.erase(std::unique(debt.begin(), debt.end()), debt.end());
    return debt;
}

} // namespace devour::agent
#endif
