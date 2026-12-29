#include "agent/linux/LinuxUserspaceTunnelRuntime.h"
#include "agent/linux/LinuxConnectProtection.h"

#include "agent/RoutingRulesCodec.h"
#include "agent/linux/LinuxProfileIdentifier.h"

#include <algorithm>
#include <ranges>
#include <stdexcept>
#include <utility>

namespace devour::agent {
namespace {

[[nodiscard]] bool lowerAsciiHex(const std::string_view value) noexcept
{
    return value.size() == 64U &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f');
        });
}

[[nodiscard]] bool printableArgument(const std::string_view value) noexcept
{
    return !value.empty() && value.size() <= 512U &&
        std::ranges::all_of(value, [](const unsigned char character) {
            return character >= 0x20U && character <= 0x7eU;
        });
}

[[nodiscard]] bool canonicalLinuxExecutablePath(
    const std::filesystem::path& value) noexcept
{
    try {
        const std::string path = value.generic_string();
        if (path.size() < 2U || path.size() > 4096U ||
            path.front() != '/' || path.back() == '/') {
            return false;
        }
        std::size_t offset = 1U;
        while (offset < path.size()) {
            const std::size_t separator = path.find('/', offset);
            const std::string_view component(
                path.data() + offset,
                (separator == std::string::npos ? path.size() : separator) -
                    offset);
            if (component.empty() || component == "." || component == "..") {
                return false;
            }
            if (separator == std::string::npos) {
                break;
            }
            offset = separator + 1U;
        }
        return true;
    } catch (...) {
        return false;
    }
}

[[nodiscard]] bool knownTransport(
    const LinuxUserspaceEndpointTransport transport) noexcept
{
    return transport == LinuxUserspaceEndpointTransport::Udp ||
        transport == LinuxUserspaceEndpointTransport::Tcp;
}

[[nodiscard]] bool knownPhase(
    const LinuxUserspaceRuntimePhase phase) noexcept
{
    return phase >= LinuxUserspaceRuntimePhase::Prepared &&
        phase <= LinuxUserspaceRuntimePhase::ProtectedIdle;
}

} // namespace

bool isCanonicalLinuxUserspaceGuardId(
    const std::string_view value) noexcept
{
    return value.size() >= 2U && value.size() <= 8U &&
        value.front() >= 'a' && value.front() <= 'z' &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9');
        });
}

bool isCanonicalLinuxTunnelInterfaceName(
    const std::string_view value) noexcept
{
    return value.size() >= 2U && value.size() <= 15U &&
        value != "." && value != ".." && value.front() != '-' &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9') ||
                character == '_' || character == '-';
        });
}

bool isValidLinuxUserspaceTunnelPlan(
    const LinuxUserspaceTunnelPlan& plan) noexcept
{
    return isCanonicalLinuxUserspaceGuardId(plan.guardId) &&
        isCanonicalLinuxTunnelInterfaceName(plan.interfaceName) &&
        plan.endpoint.port != 0U && knownTransport(plan.transport) &&
        plan.mtu >= 576U && plan.mtu <= 9000U &&
        isValidWireGuardEndpointAddress(plan.endpoint.address);
}

bool isValidLinuxUserspaceProcessConfiguration(
    const LinuxUserspaceProcessConfiguration& configuration) noexcept
{
    try {
        switch (configuration.readyLogFormat) {
        case LinuxUserspaceReadyLogFormat::Marker:
            if (configuration.readyLogMarkers.empty() || configuration.readyLogMarkers.size() > 8U) return false;
            break;
        case LinuxUserspaceReadyLogFormat::OpenVpnMachineReadable:
            if (!configuration.readyLogMarkers.empty()) return false;
            break;
        default:
            return false;
        }
        if (!canonicalLinuxExecutablePath(configuration.executablePath) ||
            !lowerAsciiHex(configuration.expectedSha256) ||
            configuration.arguments.empty() ||
            configuration.arguments.size() > 16U ||
            configuration.maximumConfigurationBytes == 0U ||
            configuration.maximumConfigurationBytes > MaximumRoutingRulesDocumentBytes ||
            (!configuration.configurationFileExtension.empty() &&
             configuration.configurationFileExtension != ".yaml") ||
            configuration.startupTimeout < std::chrono::seconds(1) ||
            configuration.startupTimeout > std::chrono::minutes(2) ||
            (!configuration.authenticatedLogMessage.empty() &&
             (!printableArgument(configuration.authenticatedLogMessage) ||
              configuration.authenticatedLogMessage.size() > 128U)) ||
            (!configuration.failedProbeLogMessage.empty() &&
             (configuration.authenticatedLogMessage.empty() ||
              !printableArgument(configuration.failedProbeLogMessage) ||
              configuration.failedProbeLogMessage.size() > 128U))) {
            return false;
        }
        return std::ranges::all_of(
                   configuration.arguments, printableArgument) &&
            std::ranges::all_of(
                   configuration.readyLogMarkers,
                   [](const std::string& marker) {
                       return printableArgument(marker) &&
                           marker.size() <= 128U;
                   });
    } catch (...) {
        return false;
    }
}

namespace {

std::string_view userspaceLogMessage(std::string_view line) noexcept
{
    if (line.size() > 4096U) return {};
    if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1U);
    }
    const auto digits = [&](const std::size_t first, const std::size_t count) {
        if (line.size() < first + count) {
            return false;
        }
        for (std::size_t index = first; index < first + count; ++index) {
            if (line[index] < '0' || line[index] > '9') {
                return false;
            }
        }
        return true;
    };
    // Go log.Ldate|Ltime[|Lmicroseconds]: "2006/01/02 15:04:05.000000 ".
    if (digits(0U, 4U) && line.size() > 20U && line[4] == '/' &&
        digits(5U, 2U) && line[7] == '/' && digits(8U, 2U) &&
        line[10] == ' ' && digits(11U, 2U) && line[13] == ':' &&
        digits(14U, 2U) && line[16] == ':' && digits(17U, 2U)) {
        std::size_t offset = 19U;
        if (line[offset] == '.') {
            ++offset;
            while (offset < line.size() && line[offset] >= '0' &&
                   line[offset] <= '9') {
                ++offset;
            }
        }
        if (offset >= line.size() || line[offset] != ' ') {
            return {};
        }
        line.remove_prefix(offset + 1U);
    }
    return line;
}

} // namespace

std::string_view linuxUserspaceProbeFailureDetail(
    const std::string_view line, const std::string_view message) noexcept
{
    auto text = userspaceLogMessage(line);
    // Xray's failed probe can inherit the severity of the outbound error.
    for (const std::string_view prefix : {"[Info] ", "[Warning] ", "[Error] "}) {
        if (!text.starts_with(prefix)) continue;
        text.remove_prefix(prefix.size());
        return !message.empty() && text.starts_with(message) ? text.substr(message.size()) : std::string_view{};
    }
    return {};
}

bool isLinuxUserspaceAuthenticationLogLine(
    std::string_view line, const std::string_view message) noexcept
{
    line = userspaceLogMessage(line);
    if (message.empty() || !line.starts_with(message)) {
        return false;
    }
    line.remove_prefix(message.size());
    return !line.empty() && line.size() <= 32U &&
        std::ranges::all_of(line, [](const char character) {
            return (character >= '0' && character <= '9') ||
                character == '.' || character == 'e' || character == 'E' ||
                character == '+' || character == '-';
        });
}

bool isValidLinuxUserspaceRuntimeJournalRecord(
    const LinuxUserspaceRuntimeJournalRecord& record) noexcept
{
    return isCanonicalLinuxProfileIdentifier(record.candidateId) &&
        (record.phase != LinuxUserspaceRuntimePhase::ProtectedIdle || record.plan.killSwitchRequested) &&
        knownPhase(record.phase) &&
        isValidLinuxUserspaceTunnelPlan(record.plan);
}

LinuxUserspaceTunnelRuntime::LinuxUserspaceTunnelRuntime(
    LinuxUserspaceTunnelPlan planTemplate,
    LinuxUserspaceProcessConfiguration processConfiguration,
    std::shared_ptr<ILinuxUserspaceProcessApi> process,
    std::shared_ptr<ILinuxUserspaceLeakGuardApi> leakGuard,
    std::shared_ptr<ILinuxTunnelInterfaceApi> interfaceApi,
    std::shared_ptr<ILinuxUserspaceRuntimeJournal> journal,
    std::shared_ptr<ILinuxUserspaceNetworkApi> network)
    : planTemplate_(std::move(planTemplate))
    , processConfiguration_(std::move(processConfiguration))
    , process_(std::move(process))
    , leakGuard_(std::move(leakGuard))
    , interfaceApi_(std::move(interfaceApi))
    , journal_(std::move(journal))
    , network_(std::move(network))
{
    processConfiguration_.ownedTunnelInterface = planTemplate_.interfaceName;
    if (!process_ || !leakGuard_ || !interfaceApi_ || !journal_ ||
        !isCanonicalLinuxUserspaceGuardId(planTemplate_.guardId) ||
        !isCanonicalLinuxTunnelInterfaceName(
            planTemplate_.interfaceName) ||
        planTemplate_.mtu < 576U || planTemplate_.mtu > 9000U ||
        !isValidLinuxUserspaceProcessConfiguration(
            processConfiguration_)) {
        throw std::invalid_argument(
            "invalid Linux userspace tunnel runtime composition");
    }

    loadJournalLocked();
}

void LinuxUserspaceTunnelRuntime::loadJournalLocked() noexcept
{
    try {
        auto loaded = journal_->load();
        if (loaded.error == LinuxUserspaceRuntimeJournalError::NotFound) {
            journalHealthy_ = true;
            return;
        }
        if (!loaded.loaded() || loaded.records.size() > 4U) return;
        for (auto& record : loaded.records) {
            if (!isValidLinuxUserspaceRuntimeJournalRecord(record) || record.plan.guardId != planTemplate_.guardId ||
                record.plan.interfaceName != planTemplate_.interfaceName || !recovered_.empty()) {
                recovered_.clear();
                return;
            }
            recovered_.push_back(std::move(record));
        }
        journalHealthy_ = true;
    } catch (...) {
        recovered_.clear();
    }
}

LinuxUserspaceTunnelRuntime::~LinuxUserspaceTunnelRuntime()
{
    (void)stopAll();
}

std::size_t LinuxUserspaceTunnelRuntime::capacity() const noexcept
{
    return 1U;
}

VpnInstanceResult LinuxUserspaceTunnelRuntime::start(
    const std::string_view candidateId,
    const WireGuardEndpoint& endpoint,
    const LinuxUserspaceEndpointTransport transport,
    const std::uint16_t mtu,
    profile::SecretBytes secretConfiguration,
    const std::uint32_t directMark,
    const bool excludeLan,
    const std::string_view xrayReadinessSocket)
{
    std::scoped_lock lock(mutex_);
    if (!journalHealthy_ || journalWritePending_ || !recovered_.empty() ||
        nextHandle_ == InvalidVpnInstanceHandle) {
        return {.error = VpnAdapterError::BackendUnavailable};
    }
    if (active_.has_value()) {
        return {.error = VpnAdapterError::AlreadyActive};
    }
    const std::string candidate(candidateId);
    if (!isCanonicalLinuxProfileIdentifier(candidate) ||
        secretConfiguration.size() == 0U ||
        secretConfiguration.size() > processConfiguration_.maximumConfigurationBytes) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }

    LinuxUserspaceTunnelPlan plan = planTemplate_;
    plan.endpoint = endpoint;
    plan.transport = transport;
    plan.mtu = mtu;
    plan.directMark = directMark;
    plan.excludeLan = excludeLan;
    plan.killSwitchRequested = LinuxConnectProtection::requested();
    if (!isValidLinuxUserspaceTunnelPlan(plan)) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    LinuxUserspaceRuntimeJournalRecord record{
        .candidateId = candidate,
        .phase = LinuxUserspaceRuntimePhase::Prepared,
        .plan = plan,
    };
    const auto failedStart = [&](const VpnAdapterError error, const std::uint64_t processToken = 0U) {
        if (cleanupPlan(plan, processToken, candidate)) return VpnInstanceResult{.error = error};
        recovered_.push_back(record);
        return VpnInstanceResult{.error = VpnAdapterError::CleanupFailure};
    };
    if (!persist(record)) {
        // The write can fail after publication. Preserve the exact plan so
        // recovery can reconcile the journal and any retained predecessor guard.
        recovered_.push_back(record);
        return {.error = VpnAdapterError::CleanupFailure};
    }
    if (plan.killSwitchRequested && !leakGuard_->install(plan)) {
        // The journal must survive an uncertain/failed atomic handover. It is
        // the recovery authority for protection possibly left by either plan.
        recovered_.push_back(record);
        return {.error = VpnAdapterError::CleanupFailure};
    }
    record.phase = LinuxUserspaceRuntimePhase::GuardInstalled;
    if (!persist(record)) {
        return failedStart(VpnAdapterError::NetworkGuardFailure);
    }

    std::optional<LinuxUserspaceProcessStart> started;
    try {
        auto configuration = processConfiguration_;
        configuration.xrayReadinessSocket = xrayReadinessSocket;
        started = process_->start(configuration, std::move(secretConfiguration));
    } catch (...) {
    }
    if (!started || !started->started()) {
        return failedStart(VpnAdapterError::AdapterCreationFailure);
    }
    record.phase = LinuxUserspaceRuntimePhase::ProcessStarted;
    if (!persist(record)) {
        return failedStart(VpnAdapterError::ConfigurationFailure, started->token);
    }

    const bool networkAdmitted = !network_ || plan.killSwitchRequested;
    if (network_) {
        bool configured = false;
        try {
            configured = networkAdmitted
                ? network_->apply(plan) && network_->observe(plan)
                : network_->prepareLink(plan);
        } catch (...) {
        }
        if (!configured) {
            return failedStart(VpnAdapterError::NetworkCommitFailure, started->token);
        }
    }
    if (networkAdmitted) {
        record.phase = LinuxUserspaceRuntimePhase::NetworkConfigured;
        if (!persist(record)) {
            return failedStart(VpnAdapterError::NetworkCommitFailure, started->token);
        }
    }

    const auto interface = interfaceApi_->observe(plan.interfaceName);
    const auto processHealth = process_->health(started->token);
    if (!interface || interface->interfaceIndex == 0U || !interface->up ||
        interface->mtu != plan.mtu || !processHealth.alive ||
        !processHealth.ready || (plan.killSwitchRequested && !leakGuard_->observe(plan)) ||
        (networkAdmitted && network_ && !network_->observe(plan))) {
        return failedStart(VpnAdapterError::ObservationFailure, started->token);
    }
    record.phase = LinuxUserspaceRuntimePhase::Verified;
    if (!persist(record)) {
        return failedStart(VpnAdapterError::NetworkCommitFailure, started->token);
    }

    auto readiness = LinuxReadinessAdmission::current();
    if (networkAdmitted && processHealth.authenticated &&
        !LinuxReadinessAdmission::publish(readiness, [] { return true; })) {
        return failedStart(VpnAdapterError::ObservationFailure, started->token);
    }
    const VpnInstanceHandle handle = nextHandle_++;
    active_ = ActiveInstance{
        .descriptor = {
            .handle = handle,
            .candidateId = candidate,
            .interfaceLuid = interface->interfaceIndex,
        },
        .plan = std::move(plan),
        .processToken = started->token,
        .readiness = std::move(readiness),
        .networkAdmitted = networkAdmitted,
    };
    return {.handle = handle};
}

VpnAdapterResult LinuxUserspaceTunnelRuntime::stop(
    const VpnInstanceHandle handle) noexcept
{
    std::scoped_lock lock(mutex_);
    if (!active_ || active_->descriptor.handle != handle) {
        return {};
    }
    return stopLocked();
}

VpnAdapterResult LinuxUserspaceTunnelRuntime::stopAll() noexcept
{
    std::scoped_lock lock(mutex_);
    if (active_) {
        return stopLocked();
    }
    return recoverLocked() ? VpnAdapterResult{}
                           : VpnAdapterResult{VpnAdapterError::CleanupFailure};
}

VpnAdapterResult LinuxUserspaceTunnelRuntime::recover() noexcept
{
    std::scoped_lock lock(mutex_);
    if (active_) {
        return {.error = VpnAdapterError::AlreadyActive};
    }
    return recoverLocked() ? VpnAdapterResult{}
                           : VpnAdapterResult{VpnAdapterError::CleanupFailure};
}

std::vector<VpnInstanceDescriptor>
LinuxUserspaceTunnelRuntime::instances() const
{
    std::scoped_lock lock(mutex_);
    return active_ ? std::vector{active_->descriptor}
                   : std::vector<VpnInstanceDescriptor>{};
}

std::optional<std::string> LinuxUserspaceTunnelRuntime::candidateId(
    const VpnInstanceHandle handle) const noexcept
{
    std::scoped_lock lock(mutex_);
    return active_ && active_->descriptor.handle == handle
        ? std::optional(active_->descriptor.candidateId)
        : std::nullopt;
}

std::optional<std::uint64_t> LinuxUserspaceTunnelRuntime::interfaceIndex(
    const VpnInstanceHandle handle) const noexcept
{
    std::scoped_lock lock(mutex_);
    return active_ && active_->descriptor.handle == handle
        ? std::optional(active_->descriptor.interfaceLuid)
        : std::nullopt;
}

std::optional<LinuxJournalUnderlay> LinuxUserspaceTunnelRuntime::trafficJournalUnderlay(
    const VpnInstanceHandle handle) const noexcept
{
    std::scoped_lock lock(mutex_);
    if (!active_ || active_->descriptor.handle != handle || active_->cleanupRequired) return std::nullopt;
    const auto pid = process_->trafficJournalProcess();
    if (pid == 0U) return std::nullopt;
    const auto& plan = active_->plan;
    return LinuxJournalUnderlay{plan.endpoint, plan.directMark, pid,
        plan.transport == LinuxUserspaceEndpointTransport::Tcp};
}

VpnAdapterHealth LinuxUserspaceTunnelRuntime::health(
    const VpnInstanceHandle handle) noexcept
{
    try {
        ActiveInstance snapshot;
        {
            std::scoped_lock lock(mutex_);
            if (!active_ || active_->descriptor.handle != handle ||
                active_->cleanupRequired || !journalHealthy_ || !recovered_.empty()) {
                return {.hardFailure = true};
            }
            snapshot = *active_;
        }
        // Native observations can block (notably systemd-resolved). Never
        // hold the lifecycle lock across a probe: deadline cleanup must be
        // able to revoke and stop this exact process while it is outstanding.
        const auto processHealth = process_->health(snapshot.processToken);
        const auto interface =
            interfaceApi_->observe(snapshot.plan.interfaceName);
        const bool guardExact = !snapshot.plan.killSwitchRequested || leakGuard_->observe(snapshot.plan);
        if (!interface ||
            interface->interfaceName != snapshot.plan.interfaceName ||
            interface->interfaceIndex != snapshot.descriptor.interfaceLuid ||
            interface->mtu != snapshot.plan.mtu || !interface->up) {
            return {.hardFailure = true};
        }
        const bool networkExact = !network_ || !snapshot.networkAdmitted || network_->observe(snapshot.plan);
        std::scoped_lock lock(mutex_);
        if (!active_ || active_->descriptor != snapshot.descriptor ||
            active_->plan != snapshot.plan || active_->processToken != snapshot.processToken ||
            active_->cleanupRequired || !journalHealthy_ || !recovered_.empty()) {
            return {.hardFailure = true};
        }
        const bool healthy = processHealth.alive && processHealth.ready &&
            guardExact && networkExact;
        const bool authenticated = processHealth.authenticated;
        if (healthy && authenticated && !LinuxReadinessAdmission::publish(active_->readiness, [&] {
            if (active_->networkAdmitted) return true;
            active_->networkAdmitted = network_->apply(snapshot.plan) && network_->observe(snapshot.plan);
            return active_->networkAdmitted;
        })) {
            return {.hardFailure = true};
        }
        return {
            .engineHealthy = healthy,
            .nativeAuthenticated = authenticated,
            .rxObserved = interface->receiveBytes > 0U,
            .hardFailure = !healthy,
            .rxBytes = interface->receiveBytes,
            .txBytes = interface->transmitBytes,
            .egressProbeHealthy = healthy && processHealth.recentProbeSuccess,
            .probeFresh = healthy && processHealth.recentProbeSuccess,
            .confirmedEgressFailure = healthy && processHealth.confirmedProbeFailure,
        };
    } catch (...) {
        return {.hardFailure = true};
    }
}

bool LinuxUserspaceTunnelRuntime::journalHealthy() const noexcept
{
    std::scoped_lock lock(mutex_);
    return journalHealthy_ && !journalWritePending_;
}

bool LinuxUserspaceTunnelRuntime::recoveryRequired() const noexcept
{
    std::scoped_lock lock(mutex_);
    return !recovered_.empty();
}

bool LinuxUserspaceTunnelRuntime::persist(
    const LinuxUserspaceRuntimeJournalRecord& record) noexcept
{
    bool persisted = false;
    try {
        persisted = isValidLinuxUserspaceRuntimeJournalRecord(record) &&
            journal_->save(record) ==
            LinuxUserspaceRuntimeJournalError::None;
    } catch (...) {
    }
    journalWritePending_ = !persisted;
    return persisted;
}

bool LinuxUserspaceTunnelRuntime::cleanupPlan(
    const LinuxUserspaceTunnelPlan& plan,
    const std::uint64_t processToken,
    const std::string& candidateId) noexcept
{
    const bool mayRepairGuard = LinuxConnectProtection::requested();
    bool protectedOutput = !plan.killSwitchRequested;
    try {
        protectedOutput = protectedOutput || leakGuard_->observe(plan) ||
            (mayRepairGuard && leakGuard_->repair(plan));
    } catch (...) {
    }
    if (!protectedOutput && mayRepairGuard) {
        // A userspace engine owns the TUN lifetime. Killing it before the
        // barrier is restored can withdraw its routes and expose underlay.
        // Confirm stopped execution instead and retain the cleanup obligation.
        if (processToken != 0U) {
            static_cast<void>(process_->quiesce(processToken));
        } else {
            static_cast<void>(process_->quiesceAll());
        }
        return false;
    }
    bool succeeded = true;
    try {
        // The barrier has been verified above. Revoke the engine before a
        // potentially blocking resolved/route cleanup can delay its stop.
        const bool stopped = processToken != 0U ? process_->stop(processToken) : process_->stopAll();
        if (!stopped) return false;
        if (network_) {
            succeeded = network_->remove(plan) && succeeded;
        }
        succeeded = interfaceApi_->remove(plan.interfaceName) && succeeded;
        if (succeeded) {
            if (!plan.killSwitchRequested) {
                journalWritePending_ = journal_->clear(plan.guardId) != LinuxUserspaceRuntimeJournalError::None;
                return !journalWritePending_;
            }
            LinuxUserspaceRuntimeJournalRecord retained{
                candidateId, LinuxUserspaceRuntimePhase::ProtectedIdle, plan};
            succeeded = persist(retained);
            if (succeeded) {
                std::erase_if(retainedGuards_, [&](const auto& value) {
                    return value.plan.guardId == plan.guardId;
                });
                retainedGuards_.push_back(std::move(retained));
            }
        }
    } catch (...) {
        succeeded = false;
    }
    return succeeded;
}

VpnAdapterResult LinuxUserspaceTunnelRuntime::stopLocked() noexcept
{
    // Invalidate outstanding observations before any operation can fail or
    // quiesce the engine. Failed cleanup must never revive the old binding.
    active_->cleanupRequired = true;
    const bool cleaned = cleanupPlan(
        active_->plan, active_->processToken, active_->descriptor.candidateId);
    if (cleaned) {
        active_.reset();
    }
    return {.error = cleaned ? VpnAdapterError::None
                             : VpnAdapterError::CleanupFailure};
}

bool LinuxUserspaceTunnelRuntime::recoverLocked() noexcept
{
    if (!journalHealthy_) loadJournalLocked();
    if (!journalHealthy_) {
        return false;
    }
    bool succeeded = true;
    try {
        for (const auto& record : recovered_) {
            if (LinuxConnectProtection::requested() && record.plan.killSwitchRequested && !leakGuard_->observe(record.plan) &&
                !leakGuard_->repair(record.plan)) {
                static_cast<void>(process_->quiesceAll());
                return false;
            }
        }
        if (recovered_.empty()) return process_->stopAll();
        for (const auto& record : recovered_) {
            succeeded = cleanupPlan(record.plan, 0U, record.candidateId) && succeeded;
        }
    } catch (...) {
        static_cast<void>(process_->quiesceAll());
        succeeded = false;
    }
    if (succeeded) {
        recovered_.clear();
    }
    return succeeded;
}

VpnAdapterResult LinuxUserspaceTunnelRuntime::releaseProtection() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!journalHealthy_ || active_ || !recovered_.empty()) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        for (auto iterator = retainedGuards_.begin(); iterator != retainedGuards_.end();) {
            if (!leakGuard_->remove(iterator->plan) ||
                journal_->clear(iterator->plan.guardId) !=
                    LinuxUserspaceRuntimeJournalError::None) {
                return {.error = VpnAdapterError::CleanupFailure};
            }
            iterator = retainedGuards_.erase(iterator);
        }
        return {};
    } catch (...) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
}

} // namespace devour::agent
