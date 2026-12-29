#include "client_runtime/RuntimePresentationView.h"
#include "app/ClientAccounts.h"
#include "client/AccessKey.h"
#include "app/CityNames.h"
#include "client_runtime/ClientKeyPool.h"
#include "agent/ProtocolDescriptor.h"
#include "agent/mobile/MobileVpnAgent.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
#include <algorithm>
#include <ranges>
#include <unordered_map>
#include <unordered_set>
namespace devour::app {
namespace {
// Keep this existing extractor context while tr() retains the original runtime
// QObject context. Catalog-context cleanup belongs to the translation round.
constexpr const char* protectedReconnectMessage = QT_TRANSLATE_NOOP("ApplicationController",
    "The VPN service has not confirmed a protected reconnect. Try again or disconnect first.");
QString toQString(const std::string& value) { return QString::fromUtf8(value.data(),static_cast<qsizetype>(value.size())); }
void addServerDescription(QVariantMap& row, const profile::ServerDescription& description)
{
    if (description.empty()) return;
    QVariantMap translations;
    for (const auto& [language, text] : description) {
        translations.insert(toQString(language), toQString(text));
    }
    const auto text = profile::localizedServerDescription(description, QLocale().name().left(2).toLower().toStdString());
    row.insert(QStringLiteral("description"), QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size())));
    row.insert(QStringLiteral("descriptionTranslations"), std::move(translations));
}
std::string_view publicProtocolCode(std::string_view executableCode) {
    if (const auto* descriptor=agent::findProtocolDescriptor(executableCode)) return descriptor->publicCatalogCode;
    return executableCode=="WireGuard" ? std::string_view{"wireguard"} : std::string_view{};
}
}
QString RuntimePresentationView::selectedPoolServerLabel() const
{
    if (runtime_.keyPool_) {
        for (const auto& value : runtime_.keyPool_->keys()) {
            const auto key = value.toMap();
            if (key.value(QStringLiteral("serverId")).toString() == runtime_.selectedPoolServerId_) {
                return key.value(QStringLiteral("serverLabel")).toString();
            }
        }
    }
    return {};
}

QString RuntimePresentationView::activeRouteSummary() const
{
    const failover::Candidate* candidate = runtime_.activeCandidate();
    return candidate == nullptr ? QString{} : routeLabel(*candidate);
}

QString RuntimePresentationView::protocolDisplayName(const std::string& protocol)
{
    // What users call the protocol; never the internal engine code.
    const agent::ProtocolDescriptor* const descriptor =
        agent::findProtocolDescriptor(protocol);
    if (descriptor == nullptr) {
        return protocol == "WireGuard" ? QStringLiteral("WireGuard") : QStringLiteral("VPN");
    }
    switch (descriptor->engine) {
    case agent::ProtocolEngineKind::WireGuard:
        return QStringLiteral("WireGuard");
    case agent::ProtocolEngineKind::AmneziaWireGuard:
        return QStringLiteral("AmneziaWG");
    case agent::ProtocolEngineKind::XrayReality:
        if (protocol == "vmess") return QStringLiteral("VMess");
        if (protocol == "trojan") return QStringLiteral("Trojan");
        if (protocol == "shadowsocks") return tr("Shadowsocks");
        if (protocol == "vless_tls") return tr("VLESS + TLS");
        return QStringLiteral("VLESS / Reality");
    case agent::ProtocolEngineKind::Hysteria2:
        return QStringLiteral("Hysteria2");
    case agent::ProtocolEngineKind::OpenVpn:
        return QStringLiteral("OpenVPN");
    }
    return QStringLiteral("VPN");
}

QString RuntimePresentationView::entryDisplayName(const std::string& entryCode) const
{
    if (runtime_.poolSourceActive_ && entryCode == "local") return selectedPoolServerLabel();
    // The operator's own name for the entry (e.g. "ENX-03"); its code in
    // capitals when the profile names none.
    if (runtime_.clientLifecycleConfigured()) {
        const auto& labels = runtime_.clientLifecycle_->connectionEntryLabels();
        if (const auto label = labels.find(entryCode);
            label != labels.end() && !label->second.displayName.empty()) {
            return QString::fromStdString(label->second.displayName);
        }
    }
    return toQString(entryCode).toUpper();
}

QString RuntimePresentationView::routeLabel(const failover::Candidate& candidate) const
{
    return tr("%1 (%2)").arg(
        entryDisplayName(candidate.entryCode), protocolDisplayName(candidate.protocol));
}

QString RuntimePresentationView::activeProtocolName() const
{
    const failover::Candidate* candidate = runtime_.activeCandidate();
    return candidate == nullptr ? QString{} : protocolDisplayName(candidate->protocol);
}

QString RuntimePresentationView::standbyRouteSummary() const
{
#if defined(__ANDROID__)
    const auto observation = runtime_.mobileServiceStandby();
    return observation.candidate ? routeLabel(*observation.candidate) : QString{};
#else
    const failover::Candidate* candidate = runtime_.core_->standbyCandidate();
    return candidate == nullptr ? QString{} : routeLabel(*candidate);
#endif
}

QString RuntimePresentationView::connectionProgress() const
{
    // One persistent line for the whole attempt - which entry and protocol,
    // which attempt of how many, and why it moved on - instead of states
    // that flash past. Never speaks of choosing an entry: with one entry in
    // the pool there is nothing to choose.
    if (!runtime_.busy()) {
        return {};
    }
    const failover::Candidate* const current = runtime_.core_->attemptCandidate();
    if (current == nullptr) {
        return tr("Preparing the connection...");
    }
    const failover::Candidate* const failed = runtime_.core_->failedCandidate();
    if (failed != nullptr && failed->id == current->id) {
        // The path that just failed is being taken down.
        return tr("%1 is not responding...").arg(routeLabel(*failed));
    }
    QString text = failed != nullptr
        ? tr("%1 is not responding - trying %2").arg(routeLabel(*failed), routeLabel(*current))
        : tr("Connecting to %1...").arg(routeLabel(*current));
    const std::size_t attempt = runtime_.core_->requestAttempts();
    const std::size_t limit = (std::max)(runtime_.core_->requestAttemptLimit(), attempt);
    if (limit > 1U && attempt >= 1U) {
        text += QLatin1Char(' ') + tr("(attempt %1 of %2)")
            .arg(static_cast<qulonglong>(attempt))
            .arg(static_cast<qulonglong>(limit));
    }
    return text;
}

QVariantList RuntimePresentationView::tunnelPaths() const
{
    QVariantList paths;
    for (const failover::TunnelDescriptor& descriptor : runtime_.core_->paths()) {
        // A readable label for display; the id stays for bookkeeping only.
        QString label;
        for (const failover::Candidate& candidate : runtime_.candidates_) {
            if (candidate.id == descriptor.candidateId) {
                label = routeLabel(candidate);
                break;
            }
        }
        paths.append(QVariantMap{
            {QStringLiteral("candidateId"), toQString(descriptor.candidateId)},
            {QStringLiteral("label"), label},
            {QStringLiteral("state"),
             QString::fromLatin1(failover::pathStateName(descriptor.state))},
        });
    }
    return paths;
}

QString RuntimePresentationView::startUnavailableReason() const
{
    // This describes the same admission gates as canStart(), rather than
    // mistaking a cached profile for permission to start a new connection.
    // Existing tunnels and activation retain their own status and actions.
    if (runtime_.serviceStopCleanupPending()) {
        switch (runtime_.desktopOwnerStopCleanup_) {
        case agent::OwnerStopCleanup::EmergencySweepCompleted:
            return tr("Emergency network cleanup finished. The VPN service is completing the Stop.");
        case agent::OwnerStopCleanup::EmergencySweepFailed:
            return tr("The VPN service could not finish emergency cleanup.");
        case agent::OwnerStopCleanup::None:
        case agent::OwnerStopCleanup::Retrying:
            return tr("The VPN service is finishing cleanup.");
        }
    }
    if (runtime_.canStart() || runtime_.canRetry() || runtime_.online() || runtime_.busy() ||
        runtime_.clientNeedsAccessKey() || runtime_.clientRecoverable()) return {};

    if (runtime_.clientPolicyRestricted()) {
        const auto policyError = runtime_.clientPolicyError();
        if (runtime_.clientPolicyFresh() && policyError == QStringLiteral("none"))
            return tr("Update Devour to connect.");
        if (policyError == QStringLiteral("expired"))
            return tr("Connection settings need to be refreshed. Check your internet connection.");
        if (policyError == QStringLiteral("api_failure"))
            return tr("Could not reach the server. Check your internet connection.");
        return tr("Could not verify the connection settings. Try again later.");
    }

    if (runtime_.sessionControlClientFactory_ && !runtime_.initialServiceDiscoveryFinished_)
        return tr("The VPN service is preparing the connection. Retrying automatically.");

    if (runtime_.awaitingConfiguredAgent_) {
        const auto error = runtime_.clientLifecycleError();
        if (error == QStringLiteral("service_identity_rejected") || error == QStringLiteral("service_incompatible"))
            return tr("The app and VPN service do not match. Run the installer to repair the app.");
        if (error == QStringLiteral("service_unavailable") ||
            error == QStringLiteral("agent_unavailable"))
            return tr("Cannot reach the VPN service. Retrying shortly.");
        if (error == QStringLiteral("transport_failure") ||
            error == QStringLiteral("request_timeout"))
            return tr("Could not reach the server. Check your internet connection.");
        if (error == QStringLiteral("revoked"))
            return tr("Access for this device was revoked. Get a new key from your VPN provider.");
        if (error == QStringLiteral("unauthorized"))
            return tr("The server refused authorization. Check the key with your VPN provider.");
        if (runtime_.clientLifecycleBusy() || error == QStringLiteral("profile_refresh_required"))
            return tr("Updating connection settings. Please wait.");
        if (!runtime_.clientProfileReady())
            return tr("Connection settings are not ready yet. Try again later.");
        return tr("The VPN service is preparing the connection. Retrying automatically.");
    }

    return tr("Check VPN protection in Settings before connecting.");
}

QString RuntimePresentationView::protectionRecoveryMessage() const
{
#if defined(__linux__) && !defined(__ANDROID__)
    if (const auto failure = runtime_.linuxNetworkRestoreFailureMessage(); !failure.isEmpty()) return failure;
#endif
    switch (runtime_.protectionRecoveryMessage_) {
    case ClientOrchestrator::RecoveryMessage::None: return {};
    case ClientOrchestrator::RecoveryMessage::Unverified:
        return tr("The recovery component could not be verified. Run the Devour installer again.");
    case ClientOrchestrator::RecoveryMessage::ConfirmationDenied:
        return tr("Recovery was not started because administrator confirmation was not granted.");
    case ClientOrchestrator::RecoveryMessage::Running:
        return tr("Checking protection and restoring internet access.");
    case ClientOrchestrator::RecoveryMessage::StillRunning:
        return tr("Recovery is still running. Please wait.");
    case ClientOrchestrator::RecoveryMessage::Restored:
        return tr("Internet access has been restored.");
    case ClientOrchestrator::RecoveryMessage::ServiceRunning:
        return tr("The VPN service is still running. Blocking has not been removed.");
    case ClientOrchestrator::RecoveryMessage::Failed:
        return tr("Could not restore internet access. Try again.");
    case ClientOrchestrator::RecoveryMessage::Unavailable:
        return tr("The recovery component is unavailable on this platform.");
    }
    return {};
}

QString RuntimePresentationView::homeActionError() const
{
    if (runtime_.serviceStopCleanupPending()) return tr("Stopped, finishing cleanup");
    if (runtime_.homeActionErrorCode_.isEmpty()) {
        if (runtime_.deferredSplitPolicyNotice_ == QStringLiteral("split_policy_update_failed"))
            return tr("Could not update the exceptions. Connect again.");
        if (!runtime_.deferredSplitPolicyNotice_.isEmpty() ||
            (runtime_.deferredExitNotice_ && !runtime_.poolSourceActive_))
            return tr(protectedReconnectMessage);
        return {};
    }
#if defined(__linux__) && !defined(__ANDROID__)
    if (runtime_.homeActionErrorCode_ == QStringLiteral("linux_startup_recovery_failed"))
        return ClientOrchestrator::linuxStartupRecoveryFailureMessage();
#endif
    if (runtime_.homeActionErrorCode_ == QStringLiteral("service_stop_unconfirmed")) return serviceDisconnectError();
    if (runtime_.homeActionErrorCode_ == QStringLiteral("invalid_access_key"))
        return tr("That key is incomplete or mistyped.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("access_key_bound"))
        return tr("This key is already bound to a device. Use another key.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("provisioning_failed"))
        return tr("The server could not set up the connection. Try again later.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("device_limit_reached"))
        return tr("The plan's device limit has been reached. Remove an old device or use another key.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("client_upgrade_required"))
        return tr("Update Devour to continue activation.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("clock_skew"))
        return tr("The computer's date and time differ from the server. Check the clock and try again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("engine_exited"))
        return tr("The VPN engine stopped unexpectedly. Try another protocol.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("engine_start_failure"))
        return tr("The VPN engine could not start. Try another protocol.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("driver_upgrade_required"))
        return tr("Windows uses an incompatible or unverified VPN driver. Update that VPN or choose another protocol. Devour does not change shared drivers automatically.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("network_unavailable"))
        return tr("Internet is unavailable. Devour will reconnect automatically when it returns.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("foreign_vpn_full_tunnel") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("other_vpn"))
        return runtime_.otherVpnName_.isEmpty()
            ? tr("Another VPN carries internet traffic. Turn it off and try again.")
            : tr("VPN adapter \"%1\" carries internet traffic. Devour cannot run alongside it. Turn it off and try again.").arg(runtime_.otherVpnName_);
    if (runtime_.homeActionErrorCode_ == QStringLiteral("foreign_vpn_transport_unsupported") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("foreign_vpn_transport_untrusted"))
        return runtime_.otherVpnName_.isEmpty()
            ? tr("The other VPN cannot be used with blocking enabled. Choose Do not block internet or turn off the other VPN.")
            : tr("VPN \"%1\" cannot be used with blocking enabled. Choose Do not block internet or turn off that VPN.").arg(runtime_.otherVpnName_);
    if (runtime_.homeActionErrorCode_ == QStringLiteral("foreign_vpn_inventory_unavailable"))
        return tr("Windows could not check the other VPNs. Choose Do not block internet or try again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("direct_lan_choice_unavailable") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("direct_lan_snapshot_unavailable"))
        return tr("Could not verify access to the local network. Refresh the connection and try again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("split_policy_invalid"))
        return tr("Could not update the exceptions. Connect again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("application_split_protocol_unavailable"))
        return tr("Application routing is unavailable for the selected protocol with this VPN service. Choose a supported protocol to keep your application policy.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("application_split_amneziawg_unsupported"))
        return tr("This VPN service cannot route AmneziaWG by application. Update the VPN service, choose WireGuard, or turn off application routing.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("routing_rule_network_unsupported"))
        return tr("WireGuard and AmneziaWG can limit only Block rules to TCP or UDP. In Routing rules, set Direct and Via VPN rules to TCP and UDP, or turn them off.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("tls_intercepted"))
        return tr("Antivirus software or a proxy is intercepting the secure connection. Add Devour to its exceptions.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("server_unavailable"))
        return tr("The server is temporarily unavailable. Retrying automatically; you can also try again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("backend_unavailable") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("unsupported_protocol") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("capability_unavailable"))
        return tr("This VPN protocol is unavailable. Choose another protocol.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("endpoint_resolution_failure"))
        return tr("Could not find the VPN server address. Check your internet connection.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("connect_deadline_exceeded"))
        return tr("The VPN server did not respond. Try another connection.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("no_handshake") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("stale_handshake") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("handshake_timeout") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("connection_timeout"))
        return tr("The VPN server did not establish a connection. Try another connection.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("rx_stalled") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("peer_rx_stalled"))
        return tr("The VPN connection is not passing traffic. Trying another connection.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("certificate_pin_failure"))
        return tr("The VPN server could not be verified. Refresh settings or try another connection.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("connection_unauthorized"))
        return tr("The VPN server did not accept the connection settings. Refresh settings or try another connection.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("userspace_retirement_debt"))
        return tr("The previous VPN connection could not be cleaned up. Send a report from About.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("adapter_operation_timeout"))
        return tr("Windows did not finish preparing the VPN adapter. Wait and try again; if this repeats, restart the computer.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("invalid_dpop_proof"))
        return tr("The server could not verify this device. Update the app and try again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("subscription_inactive"))
        return tr("The subscription is inactive. Contact your VPN provider.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("plan_quota_exhausted"))
        return tr("The plan's traffic allowance is used up. Contact your VPN provider.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("no_routes"))
        return tr("The provider has no available connections for this device. Contact your VPN provider.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("protocol_version_mismatch"))
        return tr("The app and VPN service have different versions. Run the installer again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("invalid_configuration") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("configuration_failure") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("decryption_failure"))
        return tr("The connection settings could not be applied. Try another protocol.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("network_guard_failure") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("network_commit_failure") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("adapter_creation_failure") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("adapter_state_failure"))
        return tr("Could not apply VPN network settings. Try again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("request_timeout"))
        return tr("The server did not respond in time. Try again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("transport_failure"))
        return tr("Could not reach the server. Check your internet connection.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("cancelled"))
        return tr("Activation cancelled. You can try again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("connect_failed"))
        return tr("Could not connect. Try again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("machine_busy"))
        return tr("The VPN service is finishing another operation. Please wait and try again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("protection_startup_dns_cleanup_required"))
        return tr("The VPN service could not clear DNS settings from the previous connection. Try connecting again to retry cleanup.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("protection_startup_guard_cleanup_required"))
        return tr("The VPN service could not clear firewall protection from the previous connection. Try connecting again to retry cleanup.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("protection_startup_tunnel_cleanup_required"))
        return tr("The VPN service could not remove the previous tunnel. Try connecting again to retry cleanup.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("cleanup_required") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("cleanup_failure") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("recovery_required") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("recovery_failure") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("journal_failure") ||
        runtime_.homeActionErrorCode_.startsWith(QStringLiteral("protection_")))
        return tr("The VPN service is restoring the connection. It will try again automatically.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("startup_reconnect_profile_expired"))
        return tr("The saved VPN profile is missing or expired. Get a current profile before connecting.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("saved_connection_route_unavailable"))
        return tr("No server matches the saved connection. Select an available protocol or exit, then connect.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("saved_connection_unavailable"))
        return tr("The saved connection is no longer available.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("clock_untrusted") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("profile_refresh_required") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("profile_expired") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("profile_not_applied") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("profile_unavailable") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("profile_not_yet_valid") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("selection_mismatch"))
        return tr("Updating connection settings. Please wait.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("activation_required"))
        return tr("Finish activation and try again.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("service_identity_rejected") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("service_incompatible") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("authentication_required"))
        return tr("The app and VPN service do not match. Run the installer to repair the app.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("service_unavailable") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("agent_unavailable") ||
        runtime_.homeActionErrorCode_ == QStringLiteral("unavailable"))
        return tr("Cannot reach the VPN service. Retrying shortly.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("unauthorized"))
        return tr("The key was not accepted: it may be revoked, replaced or mistyped. Get the current key from your VPN provider.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("revoked"))
        return tr("Access for this device was revoked. Get a new key from your VPN provider.");
    if (runtime_.homeActionErrorCode_ == QStringLiteral("rate_limited"))
        return tr("Too many attempts. Try again later.");
    return tr("Activation could not be completed. Try again.");
}

QVariantList RuntimePresentationView::entryServers() const
{
    if (!runtime_.retainedOperatorServers_.empty() &&
        (runtime_.poolSourceActive_ || runtime_.poolConnectionPending() || runtime_.awaitingConfiguredAgent_)) {
        auto servers = runtime_.retainedOperatorServers_;
        const auto language = QLocale().name().left(2).toLower();
        for (auto& value : servers) {
            auto row = value.toMap();
            const auto translations = row.value(QStringLiteral("descriptionTranslations")).toMap();
            if (translations.isEmpty()) continue;
            row.insert(QStringLiteral("description"),
                translations.value(language, translations.value(QStringLiteral("en"))));
            value = std::move(row);
        }
        return servers;
    }
    // A configured client shows only what the signed profile for the user's
    // key contains; before activation that is nothing. The unconfigured demo
    // shows its own placeholder plan.
    const auto* plan = &runtime_.candidates_;
    const std::map<std::string, EntryDisplayLabel>* labels = nullptr;
    if (runtime_.clientLifecycleConfigured()) {
        const auto& lifecycle = *runtime_.clientLifecycle_;
        const bool useCachedPlan = lifecycle.serviceStarting() && !lifecycle.profileReady();
        plan = useCachedPlan ? &lifecycle.cachedConnectionCandidates() : &lifecycle.connectionCandidates();
        labels = useCachedPlan ? &lifecycle.cachedConnectionEntryLabels() : &lifecycle.connectionEntryLabels();
    }

    std::vector<const failover::Candidate*> ordered;
    ordered.reserve(plan->size());
    for (const failover::Candidate& candidate : *plan) {
        ordered.push_back(&candidate);
    }
    std::ranges::stable_sort(ordered, [](const auto* left, const auto* right) {
        return left->priority < right->priority;
    });

    struct Entry {
        const std::string* code;
        QStringList protocols;
    };
    std::vector<Entry> entries;
    std::unordered_map<std::string_view, std::size_t> entryIndexes;
    for (const failover::Candidate* candidate : ordered) {
        const std::string protocol{publicProtocolCode(candidate->protocol)};
        const auto [position, inserted] = entryIndexes.try_emplace(candidate->entryCode, entries.size());
        if (inserted) entries.push_back({&candidate->entryCode, {}});
        auto& protocols = entries[position->second].protocols;
        const QString publicCode = QString::fromStdString(protocol);
        if (!protocols.contains(publicCode)) {
            protocols.append(publicCode);
        }
    }

    QVariantList servers;
    servers.reserve(static_cast<qsizetype>(entries.size()));
    for (auto& entry : entries) {
        QVariantMap server{
            {QStringLiteral("code"), QString::fromStdString(*entry.code)},
            {QStringLiteral("displayName"), QString{}},
            {QStringLiteral("city"), QString{}},
            {QStringLiteral("protocols"), std::move(entry.protocols)},
        };
        if (labels) {
            if (const auto label = labels->find(*entry.code); label != labels->end()) {
                server.insert(QStringLiteral("displayName"), QString::fromStdString(label->second.displayName));
                server.insert(QStringLiteral("city"), cityNames::display(QString::fromStdString(label->second.city)));
                addServerDescription(server, label->second.description);
                if (!label->second.countryCode.empty()) {
                    server.insert(QStringLiteral("countryCode"), QString::fromStdString(label->second.countryCode));
                }
                if (!label->second.pingHost.empty()) {
                    server.insert(QStringLiteral("pingHost"), QString::fromStdString(label->second.pingHost));
                }
            }
        }
        servers.append(std::move(server));
    }
    return servers;
}

QString RuntimePresentationView::temporaryExitRegion() const
{
    if (runtime_.poolSourceActive_) return {};
    QString chosen = runtime_.exitRegion();
    if (const auto& exits = runtime_.clientLifecycle_->exits(); exits && exits->available) {
        const auto selected = std::ranges::find(exits->options, exits->current, &client::ExitOption::code);
        if (selected != exits->options.end() && !selected->region.empty()) chosen = QString::fromStdString(selected->region);
    }
    if (!runtime_.online() || !runtime_.activeCandidate() || chosen.isEmpty() || !runtime_.lastHealthObservationAt_ ||
        std::chrono::steady_clock::now() - *runtime_.lastHealthObservationAt_ > std::chrono::seconds(45)) return {};
    const auto& sample = runtime_.core_->lastHealthSample();
    const auto& region = sample.actualExitRegion;
    if (!sample.telemetryAvailable || sample.hardFailure || !sample.engineHealthy || !sample.nativeAuthenticated ||
        !sample.probeFresh || !sample.egressVerified() || region.size() != 2U ||
        !std::ranges::all_of(region, [](const char c) { return c >= 'a' && c <= 'z'; }) ||
        QString::fromStdString(region) == chosen) return {};
    const auto observed = QString::fromStdString(region);
    return countryName(observed, false).isEmpty() ? QString{} : observed;
}

QVariantMap RuntimePresentationView::subscription() const
{
    return runtime_.clientSubscription_ ? runtime_.clientSubscription_->subscription()
                               : QVariantMap{{QStringLiteral("available"), false}};
}

QVariantMap RuntimePresentationView::exits() const
{
    QVariantMap result{{QStringLiteral("available"), false},
        {QStringLiteral("source"), runtime_.poolSourceActive_ ? QStringLiteral("saved_keys") : QStringLiteral("profile")}};
    if (runtime_.poolSourceActive_ || !runtime_.clientLifecycleConfigured()) {
        return result;
    }
    const auto& exits = runtime_.clientLifecycle_->exits();
    result.insert(QStringLiteral("refreshing"), runtime_.clientLifecycle_->exitsRefreshing());
    result.insert(QStringLiteral("busy"), runtime_.clientLifecycle_->exitBusy());
    result.insert(QStringLiteral("pendingCode"), runtime_.clientLifecycle_->pendingExitCode());
    result.insert(QStringLiteral("error"), runtime_.clientLifecycle_->exitError());
    const auto preference = runtime_.clientLifecycle_->exitPreference();
    const bool required = preference.mode == ExitMode::Required;
    result.insert(QStringLiteral("mode"), required ? QStringLiteral("required")
        : preference.mode == ExitMode::Preferred ? QStringLiteral("preferred") : QStringLiteral("automatic"));
    result.insert(QStringLiteral("chosenCode"), QString::fromStdString(preference.code));
    // Why the required exit admits no connection now; empty while it does.
    if (const auto requirement = runtime_.clientLifecycle_->exitRequirement())
        result.insert(QStringLiteral("blocked"), requirement->reason);
    if (!exits.has_value() || !exits->available || exits->options.empty()) {
        return result;
    }
    std::unordered_set<std::string> planEntries;
    for (const auto& candidate : runtime_.clientLifecycle_->connectionCandidates()) {
        planEntries.insert(candidate.entryCode);
    }
    QVariantList options;
    for (const auto& option : exits->options) {
        // How many of this device's entries lead to the exit. An exit only
        // some reach is still offered: connecting then uses those alone.
        int reachable = 0;
        for (const auto& entry : planEntries) {
            if (option.entries.empty() ||
                std::ranges::find(option.entries, entry) != option.entries.end()) {
                ++reachable;
            }
        }
        const bool compatible = runtime_.exitMatchesRoute(option, required && exits->chooseExit);
        if (!compatible && option.code == exits->current) {
            result.insert(QStringLiteral("error"), QStringLiteral("exit_route_conflict"));
        }
        QVariantMap row{
            {QStringLiteral("compatible"), compatible},
            {QStringLiteral("code"), QString::fromStdString(option.code)},
            {QStringLiteral("region"), QString::fromStdString(option.region)},
            {QStringLiteral("label"), cityNames::display(QString::fromStdString(option.label))},
            {QStringLiteral("entryCount"), reachable},
            {QStringLiteral("limited"),
                reachable < static_cast<int>(planEntries.size())},
            {QStringLiteral("locked"), option.locked},
            {QStringLiteral("exact"), !option.exactProtocols.empty()},
        };
        addServerDescription(row, option.description);
        QVariantList entryPings;
        for (const auto& sample : option.entryPings) {
            if (planEntries.contains(sample.entry)) {
                entryPings.append(QVariantMap{
                    {QStringLiteral("entry"), QString::fromStdString(sample.entry)},
                    {QStringLiteral("rttMs"), sample.milliseconds},
                });
            }
        }
        if (!entryPings.isEmpty()) {
            row.insert(QStringLiteral("entryPings"), entryPings);
        }
        options.append(std::move(row));
    }
    result.insert(QStringLiteral("planEntryCount"),
        static_cast<int>(planEntries.size()));
    result.insert(QStringLiteral("available"), true);
    result.insert(QStringLiteral("source"), runtime_.clientLifecycle_->exitsFromCache() ? QStringLiteral("cache")
        : exits->fromEntry ? QStringLiteral("entry") : QStringLiteral("operator"));
    result.insert(QStringLiteral("current"), QString::fromStdString(exits->current));
    result.insert(QStringLiteral("chooseEntry"), exits->chooseEntry);
    result.insert(QStringLiteral("chooseExit"), exits->chooseExit);
    result.insert(QStringLiteral("options"), options);
    return result;
}

QStringList RuntimePresentationView::unavailableProtocolMessages() const
{
    QStringList messages;
    for (const auto& unavailable : runtime_.unavailableProtocols_) {
        if (!agent::findProtocolDescriptor(unavailable.protocol)) continue;
        const auto name = protocolDisplayName(unavailable.protocol);
        const auto reason = agent::localAgentUnavailableReasonCode(unavailable.reasonCode);
        if (reason == "component_missing")
            messages.append(tr("%1 is unavailable because its component is missing. Run the installer again or choose another protocol.").arg(name));
        else if (reason == "access_denied")
            messages.append(tr("%1 is unavailable because Windows denied access to its component. Check antivirus software or choose another protocol.").arg(name));
        else if (reason == "integrity_rejected")
            messages.append(tr("%1 is unavailable because its component could not be verified. Run the installer again or choose another protocol.").arg(name));
        else if (reason == "driver_unavailable")
            messages.append(tr("%1 is unavailable because its network driver is unavailable. Run the installer again or choose another protocol.").arg(name));
        else
            messages.append(tr("%1 is unavailable because its component could not be prepared. Run the installer again or choose another protocol.").arg(name));
    }
    messages.removeDuplicates();
    return messages;
}

QString RuntimePresentationView::serviceDisconnectError() const
{
    switch (runtime_.serviceDisconnectError_) {
    case ClientOrchestrator::DisconnectError::None: return {};
    case ClientOrchestrator::DisconnectError::Unavailable:
        return tr("The authenticated VPN service control is unavailable.");
    case ClientOrchestrator::DisconnectError::Busy:
        return tr("The VPN service is still finishing another operation.");
    case ClientOrchestrator::DisconnectError::Unconfirmed:
        return tr("The VPN service has not confirmed disconnection yet. Retrying automatically.");
    case ClientOrchestrator::DisconnectError::RetriesExhausted:
        return tr("Could not confirm VPN cleanup. Automatic retries have stopped. Try Connect again or press Disconnect to retry.");
#if defined(__linux__) && !defined(__ANDROID__)
    case ClientOrchestrator::DisconnectError::LinuxStartupRecoveryFailed:
        return ClientOrchestrator::linuxStartupRecoveryFailureMessage();
    case ClientOrchestrator::DisconnectError::LinuxRestore:
        return runtime_.linuxNetworkRestoreFailureMessage();
#endif
    }
    return {};
}

QVariantList RuntimePresentationView::clientAccounts() const
{
    QVariantList result;
    const auto& accounts = runtime_.clientLifecycle_->accounts();
    if (!runtime_.clientLifecycleConfigured() || !accounts) {
        return result;
    }
    const std::string active = accounts->activeId();
    const QString language = QLocale().name().left(2).toLower();
    int ordinal = 0;
    for (const ClientAccount& account : accounts->list()) {
        ++ordinal;
        QString title = QString::fromStdString(account.title);
        for (const auto& [code, localized] : account.titles) {
            if (QString::fromStdString(code) == language && !localized.empty()) {
                title = QString::fromStdString(localized);
                break;
            }
        }
        result.append(QVariantMap{
            {QStringLiteral("id"), QString::fromStdString(account.id)},
            {QStringLiteral("title"), title},
            {QStringLiteral("ordinal"), ordinal},
            {QStringLiteral("expiresAt"), account.expiresAtUnixSeconds > 0
                    ? QVariant(QDateTime::fromSecsSinceEpoch(account.expiresAtUnixSeconds))
                    : QVariant()},
            {QStringLiteral("region"), QString::fromStdString(account.exitRegion)},
            {QStringLiteral("enrolled"), account.enrolled},
            {QStringLiteral("active"), account.id == active},
        });
    }
    return result;
}

QString RuntimePresentationView::countryName(const QString& code, const bool translated)
{
    if (code.size() != 2) {
        return {};
    }
    // English names from the bundled ISO 3166 table; the translation
    // catalogue carries the other languages under its "Country" context.
    static const QHash<QString, QString> names = [] {
        QHash<QString, QString> table;
        QFile file(QStringLiteral(":/devour/countries.json"));
        if (file.open(QIODevice::ReadOnly)) {
            const QJsonObject object =
                QJsonDocument::fromJson(file.readAll()).object();
            for (auto it = object.begin(); it != object.end(); ++it) {
                table.insert(it.key(), it.value().toString());
            }
        }
        return table;
    }();
    const QString english = names.value(code.toLower());
    if (english.isEmpty() || !translated) {
        return english;
    }
    return QCoreApplication::translate("Country", english.toUtf8().constData());
}

QString RuntimePresentationView::flagSource(const QString& code)
{
    if (code.size() != 2 || !code.at(0).isLetter() || !code.at(1).isLetter()) {
        return {};
    }
    const QString path =
        QStringLiteral(":/devour/flags/") + code.toLower() + QStringLiteral(".png");
    return QFile::exists(path) ? QStringLiteral("qrc") + path : QString{};
}
QString RuntimePresentationView::accessKeyInputGuidance(const QString& text)
{
    const auto parseError = client::parseAccessKey(text.toStdString()).error;
    if (parseError == client::AccessKeyError::LegacyFormat) {
        return tr("This is an old-format key — get a new key from your VPN provider");
    }
    // A pairing code may have the same length as a one-address v2 key.
    // Its missing version marker still needs the existing format guidance.
    if (parseError == client::AccessKeyError::UnsupportedVersion ||
        parseError == client::AccessKeyError::NonCanonicalPadding) {
        return tr("Enter an access key or a device pairing code from your VPN provider.");
    }
    switch (client::accessKeyInputKind(text.toStdString())) {
    case client::AccessKeyInputKind::TelegramInvite:
        return tr("Enter an access key or a device pairing code from your VPN provider.");
    case client::AccessKeyInputKind::PairingCode:
        return tr("Enter an access key or a device pairing code from your VPN provider.");
    case client::AccessKeyInputKind::Link:
        return tr("Enter an access key or a device pairing code from your VPN provider.");
    case client::AccessKeyInputKind::Oversized:
        return tr("The pasted text is too long. Enter only the key from your VPN provider.");
    case client::AccessKeyInputKind::Key:
        return {};
    }
    return {};
}

QVariantList RuntimePresentationView::accountPresentationTitles() const
{
    QVariantList result;
    const auto& accounts=runtime_.clientLifecycle_->accounts();
    if(!runtime_.clientLifecycleConfigured() || !accounts) return result;
    for(const auto& account:accounts->list()) {
        QVariantMap titles;
        for(const auto& [locale,title]:account.titles) titles.insert(QString::fromStdString(locale),QString::fromStdString(title));
        result.append(QVariantMap{{"id",QString::fromStdString(account.id)},
            {"default_title",QString::fromStdString(account.title)},{"titles",titles}});
    }
    return result;
}

}
