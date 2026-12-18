#include "app/SplitTunnelController.h"
#include "app/ResponsiveTunnelAgent.h"

#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QHostAddress>
#include <QHostInfo>
#include <QMap>
#include <QPointer>
#include <QRegularExpression>
#include <QSignalBlocker>
#include <QScopeGuard>
#include <QUrl>

#include <algorithm>
#include <optional>
#include <utility>
#include <vector>

namespace devour::app {
namespace {

constexpr auto EnabledKey = "splitTunnel/enabled";
constexpr auto InverseEnabledKey = "splitTunnel/inverseEnabledV1";
constexpr auto InversePendingKey = "splitTunnel/inversePendingV1";
constexpr auto ApplicationsEnabledKey = "splitTunnel/applicationsEnabledV1";
constexpr auto ApplicationsPendingKey = "splitTunnel/applicationsPendingV1";
constexpr auto EntriesKey = "splitTunnel/entries";
constexpr int RefreshIntervalMs = 30 * 60 * 1000;
constexpr int AdmissionRetryIntervalMs = 2 * 1000;

[[nodiscard]] std::uint32_t maskOf(const int length) noexcept
{
    return length <= 0 ? 0U : length >= 32 ? 0xffffffffU : ~(0xffffffffU >> length);
}

// "a.b.c.d" or "a.b.c.d/n", host bits cleared; nothing else.
[[nodiscard]] std::optional<agent::SplitTunnelPrefix> parsePrefix(const QString& text)
{
    const auto parts = text.split(QLatin1Char('/'));
    if (parts.size() > 2) {
        return std::nullopt;
    }
    QHostAddress address;
    if (!address.setAddress(parts.front()) ||
        address.protocol() != QAbstractSocket::IPv4Protocol) {
        return std::nullopt;
    }
    int length = 32;
    if (parts.size() == 2) {
        bool ok = false;
        length = parts.back().toInt(&ok);
        if (!ok || length < 1 || length > 32) {
            return std::nullopt;
        }
    }
    return agent::SplitTunnelPrefix{
        .address = address.toIPv4Address() & maskOf(length),
        .length = static_cast<std::uint8_t>(length),
    };
}

// The canonical form of what the user typed: a lower-case host name (from a
// bare name or a pasted URL) or an IPv4 address/network. Empty when neither.
[[nodiscard]] QString normalizeEntry(QString text)
{
    text = text.trimmed().toLower();
    if (text.isEmpty() || text.size() > 253) {
        return {};
    }
    if (parsePrefix(text)) {
        const auto prefix = *parsePrefix(text);
        const QString address = QHostAddress(prefix.address).toString();
        return prefix.length == 32 ? address : address + QLatin1Char('/') + QString::number(prefix.length);
    }
    if (text.contains(QStringLiteral("://"))) {
        text = QUrl(text).host();
    } else {
        const auto cut = text.indexOf(QRegularExpression(QStringLiteral("[/?#:]")));
        if (cut >= 0) {
            text.truncate(cut);
        }
    }
    while (text.endsWith(QLatin1Char('.'))) {
        text.chop(1);
    }
    if (text.startsWith(QStringLiteral("*."))) {
        text.remove(0, 2);
    }
    const QString ace = QString::fromLatin1(QUrl::toAce(text));
    static const QRegularExpression hostName(QStringLiteral(
        "^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9-]{2,63}$"));
    return hostName.match(ace).hasMatch() && !parsePrefix(ace) ? ace : QString{};
}

[[nodiscard]] QStringList lookupNames(const QString& entry)
{
    if (parsePrefix(entry)) return {};
    QStringList names{entry};
    if (!entry.startsWith(QStringLiteral("www."))) names.append(QStringLiteral("www.") + entry);
    return names;
}

} // namespace

SplitTunnelController::SplitTunnelController(
    std::shared_ptr<SplitTunnelSettings> settings, QObject* parent)
    : SplitTunnelController(std::move(settings), SplitTunnelControllerOptions{}, parent)
{
}

SplitTunnelController::SplitTunnelController(std::shared_ptr<SplitTunnelSettings> settings,
    SplitTunnelControllerOptions options, QObject* parent)
    : QObject(parent)
    , shared_(std::move(settings))
    , settings_(options.settingsFile.isEmpty() ? std::make_unique<QSettings>() :
        std::make_unique<QSettings>(options.settingsFile, QSettings::IniFormat))
    , applicationDraft_(new ApplicationSplitDraft(options.settingsFile, this))
    , inverseDraft_(new InverseSplitDraft(options.settingsFile, this))
    , options_(std::move(options))
{
    if (!options_.lookupHost) {
        options_.lookupHost = [](const QString& name, QObject* context, SplitTunnelControllerOptions::LookupCallback callback) {
            return QHostInfo::lookupHost(name, context, std::move(callback));
        };
        options_.abortLookup = [](const int id) { QHostInfo::abortHostLookup(id); };
    }
    enabled_ = settings_->value(QString::fromLatin1(EnabledKey), false).toBool();
    inverseEnabled_ = settings_->value(QString::fromLatin1(InverseEnabledKey), false).toBool();
    pendingInverse_ = settings_->value(QString::fromLatin1(InversePendingKey), false).toBool();
    applicationsEnabled_ = settings_->value(QString::fromLatin1(ApplicationsEnabledKey), false).toBool();
    pendingApplications_ = settings_->value(QString::fromLatin1(ApplicationsPendingKey), false).toBool();
    if (pendingApplications_) { applicationsEnabled_ = true; admissionError_ = QStringLiteral("admission"); }
    if (pendingInverse_) {
        // The UI may have crashed after the service durably admitted Include
        // but before the enabled preference was saved. Recover the recorded
        // user intent and require admission again; never send startup Off.
        inverseEnabled_ = true;
        admissionError_ = QStringLiteral("admission");
    }
    inverseDraft_->beginChange_ = [this] { return beginMutation(); };
    inverseDraft_->finishChange_ = [this] { finishMutation(); };
    applicationDraft_->beginChange_ = [this] { return beginMutation(); };
    applicationDraft_->finishChange_ = [this] { finishMutation(); };
    connect(inverseDraft_, &InverseSplitDraft::changed, this, [this] {
        if (inverseEnabled_) publish();
        emit changed();
    });
    inverseDraft_->admitChange_ = [this](const QStringList& entries) -> QString {
        if (pendingInverse_ && !inverseEnabled_) return rejectPolicy(QStringLiteral("admission"));
        if (!inverseEnabled_) return {};
        const auto policy = combinedPolicy(enabled_, true, applicationsEnabled_,
            applicationDraft_->mode(), applicationDraft_->entries(), entries);
        if (!agent::isValidSplitTunnelPolicy(policy)) return rejectPolicy(QStringLiteral("corrupt"));
        if (const auto error = admit(policy); !error.isEmpty()) return rejectPolicy(error);
        admissionError_.clear();
        policyError_.clear();
        return {};
    };
    inverseDraft_->rollbackChange_ = [this] { rollbackAdmission(); };
    connect(applicationDraft_, &ApplicationSplitDraft::changed, this, [this] {
        if (liveApplicationPolicyPending_) {
            auto policy = std::exchange(liveApplicationPolicyPending_, std::nullopt);
            admittedPolicy_ = *policy;
            liveApplicationPolicyRecoveryPending_ = false;
            liveApplicationPolicyRecoveryEdit_.reset();
            liveApplicationPolicyReplayedOffline_ = false;
            // The service updated the running session before the draft was saved.
            // policyUpdated schedules the legacy Stop/Connect workflow.
            shared_->set(std::move(*policy), {}, noIntentReleaseAllowed());
        } else if (applicationsEnabled_) {
            publish();
        }
        emit changed();
    });
    applicationDraft_->active_ = [this] { return applicationsEnabled_; };
    applicationDraft_->admitChange_ = [this](const QString& mode, const QStringList& entries) -> QString {
        if (!applicationsEnabled_) return {};
        if (applicationSessionActive_) {
            if (!liveApplicationPolicyAvailable() || mode != applicationDraft_->mode())
                return QStringLiteral("disconnect");
            auto policy = shared_->policy();
            const auto draftMode = mode == QStringLiteral("include")
                ? agent::SplitTunnelMode::Include : agent::SplitTunnelMode::Exclude;
            if (pendingApplications_ || policy.applicationsMode != draftMode) return QStringLiteral("admission");
            if (entries == applicationDraft_->entries() && !applicationDraft_->invalidStoredDraft()) return {};
            std::vector<std::string> executables;
            executables.reserve(static_cast<std::size_t>(entries.size()));
            for (const auto& entry : entries) executables.push_back(entry.toUtf8().toStdString());
            if (executables != policy.executables) {
                policy.executables = std::move(executables);
                if (!agent::isValidSplitTunnelPolicy(policy)) return QStringLiteral("corrupt");
                const auto connectionGeneration = applicationConnectionGeneration_;
                applicationPolicyConnectRevision_ = shared_->connectedPolicyRevision();
                const auto onOriginalConnection = [&] {
                    return applicationConnected_ && applicationConnectionGeneration_ == connectionGeneration &&
                        shared_->connectedPolicyRevision() == applicationPolicyConnectRevision_;
                };
                auto error = admitLiveApplications(policy);
                if (error.isEmpty() && !onOriginalConnection())
                    error = QStringLiteral("pending");
                if (error == QStringLiteral("pending")) {
                    if (liveApplicationPolicyRecoveryAdmission_) liveApplicationPolicyRecoveryEdit_ = policy;
                    holdLiveApplicationPolicyRecovery();
                    // The service recognizes the identical admitted policy
                    // without repeating a committed live edit. Replaying a
                    // user's change belongs to the original live connection.
                    if (onOriginalConnection()) error = admitLiveApplications(policy);
                    if (!error.isEmpty() || !onOriginalConnection())
                        return QStringLiteral("pending");
                }
                if (!error.isEmpty()) {
                    if (error == QStringLiteral("routing_rules_rollback_failed")) markLiveApplicationPolicyUncertain();
                    if (error == QStringLiteral("capability")) {
                        applicationRoutingCapabilities_->liveApplicationPolicyAvailable = false;
                        emit changed();
                    }
                    return error.startsWith(QStringLiteral("routing_rules_")) ? QStringLiteral("admission") : error;
                }
            }
            admissionError_.clear();
            policyError_.clear();
            liveApplicationPolicyPending_ = std::move(policy);
            return {};
        }
        if (routingRulesOwnSnapshot_) return rejectPolicy(QStringLiteral("conflict"));
        if ((mode == QStringLiteral("include") && enabled_) ||
            (mode == QStringLiteral("exclude") && inverseEnabled_)) return rejectPolicy(QStringLiteral("conflict"));
        const auto policy = combinedPolicy(enabled_, inverseEnabled_, true, mode, entries, inverseDraft_->entries());
        if (!agent::isValidSplitTunnelPolicy(policy)) return rejectPolicy(QStringLiteral("corrupt"));
        if (const auto error = admit(policy); !error.isEmpty()) return rejectPolicy(error);
        admissionError_.clear();
        policyError_.clear();
        return {};
    };
    applicationDraft_->rollbackChange_ = [this] {
        if (!liveApplicationPolicyPending_) {
            if (!applicationSessionActive_) rollbackAdmission();
            return;
        }
        const auto candidate = std::exchange(liveApplicationPolicyPending_, std::nullopt);
        liveApplicationPolicyRecoveryEdit_.reset();
        const auto previous = shared_->policy();
        if (*candidate != previous) {
            applicationPolicyConnectRevision_ = shared_->connectedPolicyRevision();
            const auto error = admitLiveApplications(previous);
            if (error == QStringLiteral("pending") || (!error.isEmpty() && liveApplicationPolicyRecoveryPending_))
                holdLiveApplicationPolicyRecovery();
            else if (!error.isEmpty())
                markLiveApplicationPolicyUncertain();
            else if (liveApplicationPolicyRecoveryPending_) {
                liveApplicationPolicyRecoveryPending_ = false;
                shared_->set(previous, {}, noIntentReleaseAllowed());
                emit changed();
            }
        }
    };
    for (const QString& entry : settings_->value(QString::fromLatin1(EntriesKey)).toStringList()) {
        const QString normalized = normalizeEntry(entry);
        if (!normalized.isEmpty() && !entries_.contains(normalized) && entries_.size() < MaximumEntries) {
            entries_.append(normalized);
        }
    }
    refreshTimer_.setInterval(RefreshIntervalMs);
    connect(&refreshTimer_, &QTimer::timeout, this, &SplitTunnelController::refresh);
    refreshTimer_.start();
    admissionRetryTimer_.setInterval(AdmissionRetryIntervalMs);
    connect(&admissionRetryTimer_, &QTimer::timeout, this, &SplitTunnelController::refresh);
    refresh();
}

SplitTunnelController::~SplitTunnelController()
{
    ++generation_;
    cancelLookups();
}

bool SplitTunnelController::beginMutation(const bool allowPolicyRecovery)
{
    if (mutationPending_ || (liveApplicationPolicyRecoveryPending_ && !allowPolicyRecovery)) return false;
    // Admission may process user input and DNS completions in a nested loop.
    // Hold one gate until persistence and publication of that candidate finish.
    mutationPending_ = true;
    inverseDraft_->mutationPending_ = true;
    applicationDraft_->mutationPending_ = true;
    emit mutationPendingChanged();
    emit inverseDraft_->mutationPendingChanged();
    emit applicationDraft_->mutationPendingChanged();
    return true;
}

void SplitTunnelController::finishMutation()
{
    publishIntentEligibility();
    updateAdmissionRetry();
    const auto callbacks = std::exchange(deferredCallbacks_, {});
    const bool refresh = std::exchange(refreshDeferred_, false);
    mutationPending_ = false;
    inverseDraft_->mutationPending_ = liveApplicationPolicyRecoveryPending_;
    applicationDraft_->mutationPending_ = liveApplicationPolicyRecoveryPending_;
    emit mutationPendingChanged();
    emit inverseDraft_->mutationPendingChanged();
    emit applicationDraft_->mutationPendingChanged();
    for (const auto& callback : callbacks) QTimer::singleShot(0, this, callback);
    if (refresh) QTimer::singleShot(0, this, &SplitTunnelController::refresh);
}

bool SplitTunnelController::noIntentReleaseAllowed() const noexcept
{
    return !routingRulesOwnSnapshot_ && !enabled_ && !inverseEnabled_ && !applicationsEnabled_ &&
        !pendingInverse_ && !pendingApplications_;
}

void SplitTunnelController::publishIntentEligibility()
{
    if (!shared_) return;
    const auto snapshot = shared_->snapshot();
    const bool allowed = noIntentReleaseAllowed();
    if (snapshot.noIntentReleaseAllowed != allowed)
        shared_->set(snapshot.policy, snapshot.validationError, allowed);
}

void SplitTunnelController::updateAdmissionRetry()
{
    if (liveApplicationPolicyRecoveryPending_ || (policyAdmission_ && noIntentReleaseAllowed() && !admissionError_.isEmpty())) {
        if (!admissionRetryTimer_.isActive()) admissionRetryTimer_.start();
    } else {
        admissionRetryTimer_.stop();
    }
}

QString SplitTunnelController::canonicalExclusionEntry(const QString& text)
{
    const auto normalized = normalizeEntry(text);
    if (normalized.isEmpty()) return {};
    if (const auto prefix = parsePrefix(normalized); prefix && !agent::isValidSplitTunnelPrefix(*prefix)) return {};
    return normalized;
}

RuntimeSplitPolicyDraft SplitTunnelController::runtimeDraftSnapshot() const
{
    RuntimeSplitPolicyDraft draft;
    draft.expectedFingerprint = runtimeDraftFingerprint();
    draft.exclusionsEnabled = enabled_;
    draft.inverseEnabled = inverseEnabled_;
    draft.applicationsEnabled = applicationsEnabled_;
    draft.exclusionEntries = entries_;
    draft.inverseEntries = inverseDraft_->entries();
    draft.applicationMode = applicationDraft_->mode();
    draft.applicationEntries = applicationDraft_->entries();
    return draft;
}

QByteArray SplitTunnelController::runtimeDraftFingerprint() const
{
    const QJsonObject object{{"exclusions_enabled", enabled_}, {"inverse_enabled", inverseEnabled_},
        {"applications_enabled", applicationsEnabled_}, {"exclusions", QJsonArray::fromStringList(entries_)},
        {"inverse", QJsonArray::fromStringList(inverseDraft_->entries())},
        {"applications", QJsonArray::fromStringList(applicationDraft_->entries())},
        {"application_mode", applicationDraft_->mode()}, {"protocol", applicationProtocol_},
        {"pending_inverse", pendingInverse_}, {"pending_applications", pendingApplications_},
        {"invalid_inverse", inverseDraft_->invalidStoredDraft()},
        {"invalid_applications", applicationDraft_->invalidStoredDraft()},
        {"admission_error", admissionError_}};
    return QCryptographicHash::hash(QJsonDocument(object).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex();
}

QString SplitTunnelController::applyRuntimeDraft(const RuntimeSplitPolicyDraft& draft,
    const std::function<bool()>& currentAdmission)
{
    const auto admittedNow = [&] {
        try { return currentAdmission && currentAdmission(); } catch (...) { return false; }
    };
    if (!available()) return QStringLiteral("unavailable");
    if (!admittedNow()) return QStringLiteral("revoked");
    if (draft.expectedFingerprint.isEmpty() || draft.expectedFingerprint != runtimeDraftFingerprint())
        return QStringLiteral("stale_revision");
    if (inverseDraft_->invalidStoredDraft() || applicationDraft_->invalidStoredDraft()) return QStringLiteral("corrupt");
    if (draft.exclusionEntries.size() > MaximumEntries || draft.inverseEntries.size() > InverseSplitDraft::MaximumEntries ||
        draft.applicationEntries.size() > ApplicationSplitDraft::MaximumEntries) return QStringLiteral("limit");
    if (draft.applicationMode != QStringLiteral("include") && draft.applicationMode != QStringLiteral("exclude"))
        return QStringLiteral("mode");
    QSet<QString> seen;
    for (const auto& value : draft.exclusionEntries) {
        if (canonicalExclusionEntry(value) != value || value.isEmpty() || seen.contains(value)) return QStringLiteral("invalid");
        seen.insert(value);
    }
    seen.clear();
    for (const auto& value : draft.inverseEntries) {
        if (InverseSplitDraft::canonicalEntry(value) != value || value.isEmpty() || seen.contains(value)) return QStringLiteral("invalid");
        seen.insert(value);
    }
    seen.clear();
    for (const auto& value : draft.applicationEntries) {
        if (ApplicationSplitDraft::canonicalExecutable(value) != value || value.isEmpty() || seen.contains(value.toCaseFolded()))
            return QStringLiteral("invalid");
        seen.insert(value.toCaseFolded());
    }
    if ((routingRulesOwnSnapshot_ && (draft.exclusionsEnabled || draft.inverseEnabled || draft.applicationsEnabled)) ||
        (draft.exclusionsEnabled && draft.inverseEnabled) || (draft.applicationsEnabled &&
        ((draft.applicationMode == QStringLiteral("include") && draft.exclusionsEnabled) ||
         (draft.applicationMode == QStringLiteral("exclude") && draft.inverseEnabled)))) return QStringLiteral("conflict");
    if (draft.applicationsEnabled && !applicationRoutingAvailable()) return QStringLiteral("protocol");
    const auto policy = combinedPolicy(draft.exclusionsEnabled, draft.inverseEnabled, draft.applicationsEnabled,
        draft.applicationMode, draft.applicationEntries, draft.inverseEntries, &draft.exclusionEntries);
    if (!agent::isValidSplitTunnelPolicy(policy)) return QStringLiteral("corrupt");
    // An inactive editor has a real local persistence effect. Claiming active
    // routing, including removal of retained intent, requires the existing
    // acknowledged PolicyAdmission transaction.
    const bool requiresBackend = draft.exclusionsEnabled || draft.inverseEnabled || draft.applicationsEnabled ||
        enabled_ || inverseEnabled_ || applicationsEnabled_ || pendingInverse_ || pendingApplications_ || !admissionError_.isEmpty();
    if (requiresBackend && !policyAdmission_) return QStringLiteral("backend_unavailable");
    if (!beginMutation()) return QStringLiteral("busy");
    const auto finish = qScopeGuard([this] { finishMutation(); });
    if (draft.expectedFingerprint != runtimeDraftFingerprint()) return QStringLiteral("stale_revision");
    if (!admittedNow()) return QStringLiteral("revoked");

    auto store = options_.settingsFile.isEmpty() ? std::make_unique<QSettings>() :
        std::make_unique<QSettings>(options_.settingsFile, QSettings::IniFormat);
    const QString inverseKey = QStringLiteral("splitTunnel/inverseDraftV1");
    const QString applicationKey = QStringLiteral("splitTunnel/applicationDraftV1");
    const QStringList keys{QString::fromLatin1(EnabledKey), QString::fromLatin1(InverseEnabledKey),
        QString::fromLatin1(InversePendingKey), QString::fromLatin1(ApplicationsEnabledKey),
        QString::fromLatin1(ApplicationsPendingKey), QString::fromLatin1(EntriesKey), inverseKey, applicationKey};
    QMap<QString, QVariant> previous;
    QSet<QString> existed;
    for (const auto& key : keys) {
        if (store->contains(key)) existed.insert(key);
        previous.insert(key, store->value(key));
    }
    if (store->status() != QSettings::NoError || !store->isWritable()) return QStringLiteral("storage");
    const auto restoreValues = [&] {
        for (const auto& key : keys) {
            if (existed.contains(key)) store->setValue(key, previous.value(key));
            else store->remove(key);
        }
        store->sync();
        pendingInverse_ = previous.value(QString::fromLatin1(InversePendingKey), false).toBool();
        pendingApplications_ = previous.value(QString::fromLatin1(ApplicationsPendingKey), false).toBool();
    };
    const bool newInverse = draft.inverseEnabled && !inverseEnabled_;
    const bool newApplications = draft.applicationsEnabled && !applicationsEnabled_;
    if (newInverse || newApplications) {
        if (newInverse) store->setValue(QString::fromLatin1(InversePendingKey), true);
        if (newApplications) store->setValue(QString::fromLatin1(ApplicationsPendingKey), true);
        store->sync();
        if (store->status() != QSettings::NoError) { restoreValues(); return QStringLiteral("storage"); }
        if (newInverse) pendingInverse_ = true;
        if (newApplications) pendingApplications_ = true;
        publishIntentEligibility();
    }
    if (!admittedNow()) return QStringLiteral("revoked");
    if (policyAdmission_ && !routingRulesOwnSnapshot_) {
        if (const auto error = admit(policy); !error.isEmpty()) {
            // An unknown acknowledged effect retains the durable pending
            // intent, exactly as the existing individual enable methods do.
            if (error != QStringLiteral("admission") && admittedNow()) restoreValues();
            return rejectPolicy(error);
        }
    }
    // Admission may process Stop in a nested event loop. A revoked action
    // must never persist its candidate or roll back over the winning Stop.
    if (!admittedNow()) return QStringLiteral("revoked");
    const QJsonArray inverse{1, QJsonArray::fromStringList(draft.inverseEntries)};
    const QJsonObject applications{{"version", 1}, {"mode", draft.applicationMode},
        {"entries", QJsonArray::fromStringList(draft.applicationEntries)}};
    store->setValue(QString::fromLatin1(EnabledKey), draft.exclusionsEnabled);
    store->setValue(QString::fromLatin1(InverseEnabledKey), draft.inverseEnabled);
    store->setValue(QString::fromLatin1(ApplicationsEnabledKey), draft.applicationsEnabled);
    store->setValue(QString::fromLatin1(EntriesKey), draft.exclusionEntries);
    store->setValue(inverseKey, QString::fromUtf8(QJsonDocument(inverse).toJson(QJsonDocument::Compact)));
    store->setValue(applicationKey, QString::fromUtf8(QJsonDocument(applications).toJson(QJsonDocument::Compact)));
    store->setValue(QString::fromLatin1(InversePendingKey), false);
    store->setValue(QString::fromLatin1(ApplicationsPendingKey), false);
    store->sync();
    if (store->status() != QSettings::NoError) {
        restoreValues();
        if (admittedNow()) rollbackAdmission();
        return QStringLiteral("storage");
    }
    enabled_ = draft.exclusionsEnabled;
    inverseEnabled_ = draft.inverseEnabled;
    applicationsEnabled_ = draft.applicationsEnabled;
    entries_ = draft.exclusionEntries;
    pendingInverse_ = false;
    pendingApplications_ = false;
    inverseDraft_->entries_ = draft.inverseEntries;
    inverseDraft_->invalidStoredDraft_ = false;
    applicationDraft_->entries_ = draft.applicationEntries;
    applicationDraft_->mode_ = draft.applicationMode;
    applicationDraft_->invalidStoredDraft_ = false;
    admissionError_.clear();
    policyError_.clear();
    // Existing observers see one final canonical snapshot; unchanged GUI
    // entry points retain their historical per-edit notifications.
    emit inverseDraft_->changed();
    emit applicationDraft_->changed();
    resolveAll();
    emit changed();
    return {};
}

bool SplitTunnelController::available() const noexcept
{
#ifdef _WIN32
    return shared_ != nullptr;
#else
    return false;
#endif
}

bool SplitTunnelController::enabled() const noexcept
{
    return enabled_;
}

bool SplitTunnelController::applicationRoutingAvailable() const noexcept
{
    if (!available()) return false;
    const auto protocol = applicationProtocol_.toStdString();
    return applicationRoutingCapabilities_
        ? agent::applicationSplitTunnelProtocolAdvertised(*applicationRoutingCapabilities_, protocol)
        : agent::applicationSplitTunnelProtocolSupported(protocol);
}

bool SplitTunnelController::liveApplicationPolicyAvailable() const noexcept
{
    return applicationConnected_ && !liveApplicationPolicyRecoveryPending_ &&
        liveApplicationPolicyAdmission_ && applicationRoutingAvailable() &&
        applicationRoutingCapabilities_ && applicationRoutingCapabilities_->liveApplicationPolicyAvailable;
}

void SplitTunnelController::setApplicationConnectionState(const bool sessionActive, const bool connected)
{
    const bool wasAvailable = liveApplicationPolicyAvailable();
    if (connected != applicationConnected_) {
        ++applicationConnectionGeneration_;
        if (applicationRoutingCapabilities_) applicationRoutingCapabilities_->liveApplicationPolicyAvailable = false;
    }
    applicationSessionActive_ = sessionActive;
    applicationConnected_ = connected;
    if (wasAvailable != liveApplicationPolicyAvailable()) emit changed();
}

void SplitTunnelController::setLiveApplicationPolicyAdmission(PolicyAdmission admission, PolicyAdmission recoveryAdmission)
{
    const bool wasAvailable = liveApplicationPolicyAvailable();
    liveApplicationPolicyAdmission_ = std::move(admission);
    liveApplicationPolicyRecoveryAdmission_ = std::move(recoveryAdmission);
    if (wasAvailable != liveApplicationPolicyAvailable()) emit changed();
}

void SplitTunnelController::setApplicationProtocol(QString protocol)
{
    // The route picker uses public catalog codes; service candidates use canonical codes.
    if (protocol == QStringLiteral("xray")) protocol = QStringLiteral("xray_client");
    if (protocol == QStringLiteral("wireguard")) protocol = QStringLiteral("wg_adaptive");
    // Every connection update (traffic counters included) restates the
    // protocol. An unchanged one must not pass the mutation gate: the gate
    // briefly disables the editors, which closes an open drop-down list.
    if (!mutationPending_ && applicationProtocol_ == protocol) return;
    if (mutationPending_) {
        deferredCallbacks_.append([this, protocol] { setApplicationProtocol(protocol); });
        return;
    }
    if (!beginMutation(true)) return;
    const auto finish = qScopeGuard([this] { finishMutation(); });
    if (applicationProtocol_ == protocol) return;
    applicationProtocol_ = std::move(protocol);
    applicationDraft_->routingAvailable_ = applicationRoutingAvailable();
    emit applicationDraft_->changed();
    emit changed();
}

void SplitTunnelController::setApplicationRoutingCapabilities(agent::LocalAgentCapabilities capabilities)
{
    if (mutationPending_) {
        deferredCallbacks_.append([this, capabilities = std::move(capabilities)] {
            setApplicationRoutingCapabilities(capabilities);
        });
        return;
    }
    const auto availableBefore = applicationRoutingAvailable();
    const auto liveBefore = liveApplicationPolicyAvailable();
    if (capabilities.available) applicationRoutingCapabilities_ = std::move(capabilities);
    else if (applicationRoutingCapabilities_) applicationRoutingCapabilities_->liveApplicationPolicyAvailable = false;
    const auto availableNow = applicationRoutingAvailable();
    if (availableBefore != availableNow) {
        applicationDraft_->routingAvailable_ = availableNow;
        emit applicationDraft_->changed();
    }
    if (availableBefore != availableNow || liveBefore != liveApplicationPolicyAvailable()) emit changed();
}

void SplitTunnelController::setEnabled(const bool enabled)
{
    (void)requestExclusionsEnabled(enabled);
}

QString SplitTunnelController::rejectPolicy(QString error)
{
    policyError_ = std::move(error);
    if (policyError_ == QStringLiteral("admission")) {
        admissionError_ = policyError_;
        if (shared_ && shared_->validationError() != "admission") {
            shared_->set(shared_->policy(), "admission", noIntentReleaseAllowed());
            emit policyUpdated();
        }
    }
    emit changed();
    return policyError_;
}

bool SplitTunnelController::persistFlag(const char* key, const bool enabled)
{
    const auto settings = options_.settingsFile.isEmpty() ? std::make_unique<QSettings>() :
        std::make_unique<QSettings>(options_.settingsFile, QSettings::IniFormat);
    const QString name = QString::fromLatin1(key);
    const bool existed = settings->contains(name);
    const QVariant previous = settings->value(name);
    if (settings->status() != QSettings::NoError || !settings->isWritable()) return false;
    settings->setValue(name, enabled);
    settings->sync();
    if (settings->status() == QSettings::NoError) return true;
    if (existed) settings->setValue(name, previous);
    else settings->remove(name);
    settings->sync();
    return false;
}

QString SplitTunnelController::requestExclusionsEnabled(const bool enabled)
{
    if (!beginMutation()) return QStringLiteral("busy");
    const auto finish = qScopeGuard([this] { finishMutation(); });
    if (enabled && (routingRulesOwnSnapshot_ || inverseEnabled_ || pendingInverse_ ||
        (applicationsEnabled_ && applicationDraft_->mode() == QStringLiteral("include"))))
        return rejectPolicy(QStringLiteral("conflict"));
    if (enabled_ == enabled) {
        policyError_.clear();
        emit changed();
        return {};
    }
    if (applicationsEnabled_) {
        const auto policy = combinedPolicy(enabled, inverseEnabled_, true, applicationDraft_->mode(),
            applicationDraft_->entries(), inverseDraft_->entries());
        if (const auto error = admit(policy); !error.isEmpty()) return rejectPolicy(error);
    }
    if (enabled && noIntentReleaseAllowed() && !admissionError_.isEmpty()) {
        // Startup reconciliation may have failed while the service was down.
        // Clear its retained guard while all preferences are still disabled;
        // ordinary Exclude admission is not proof that guard was released.
        if (const auto error = admit({}); !error.isEmpty()) return rejectPolicy(error);
        admissionError_.clear();
        policyError_.clear();
    }
    // The legacy exclusion path is admitted by the connection owner after its
    // resolved snapshot is published. Switching an active inverse policy off
    // always uses the acknowledged service path below.
    if (enabled_ != enabled) {
        if (!persistFlag(EnabledKey, enabled)) {
            if (applicationsEnabled_) rollbackAdmission();
            return rejectPolicy(QStringLiteral("storage"));
        }
        enabled_ = enabled;
    }
    policyError_.clear();
    publish();
    emit changed();
    return {};
}

QString SplitTunnelController::requestInverseEnabled(const bool enabled)
{
    if (!beginMutation()) return QStringLiteral("busy");
    const auto finish = qScopeGuard([this] { finishMutation(); });
    if (enabled && (routingRulesOwnSnapshot_ || enabled_ ||
        (applicationsEnabled_ && applicationDraft_->mode() == QStringLiteral("exclude"))))
        return rejectPolicy(QStringLiteral("conflict"));
    if (enabled && inverseDraft_->invalidStoredDraft()) return rejectPolicy(QStringLiteral("corrupt"));
    if (inverseEnabled_ == enabled && !enabled && !pendingInverse_ &&
        admissionError_.isEmpty()) {
        policyError_.clear();
        emit changed();
        return {};
    }
    const auto policy = combinedPolicy(enabled_, enabled, applicationsEnabled_, applicationDraft_->mode(),
        applicationDraft_->entries(), inverseDraft_->entries());
    if (enabled && !agent::isValidSplitTunnelPolicy(policy)) return rejectPolicy(QStringLiteral("corrupt"));
    const bool newEnable = enabled && !inverseEnabled_;
    if (newEnable) {
        if (!persistFlag(InversePendingKey, true)) return rejectPolicy(QStringLiteral("storage"));
        pendingInverse_ = true;
        // Admission can run a nested event loop. Publish the durable intent
        // before entering it so another connect cannot release its guard.
        publishIntentEligibility();
    }
    if (const auto error = admit(policy); !error.isEmpty()) {
        if (newEnable && error != QStringLiteral("admission") && persistFlag(InversePendingKey, false))
            pendingInverse_ = false;
        return rejectPolicy(error);
    }
    admissionError_.clear();
    if (inverseEnabled_ != enabled) {
        if (!persistFlag(InverseEnabledKey, enabled)) {
            rollbackAdmission();
            if (admissionError_.isEmpty() && persistFlag(InversePendingKey, false)) pendingInverse_ = false;
            return rejectPolicy(admissionError_.isEmpty() ? QStringLiteral("storage") : QStringLiteral("admission"));
        }
        inverseEnabled_ = enabled;
    }
    if (pendingInverse_ && persistFlag(InversePendingKey, false)) pendingInverse_ = false;
    policyError_.clear();
    resolveAll();
    emit changed();
    return {};
}

QString SplitTunnelController::requestApplicationsEnabled(const bool enabled)
{
    if (!beginMutation()) return QStringLiteral("busy");
    const auto finish = qScopeGuard([this] { finishMutation(); });
    if (applicationSessionActive_ && enabled != applicationsEnabled_) return QStringLiteral("disconnect");
    if (routingRulesOwnSnapshot_ && enabled != applicationsEnabled_) return rejectPolicy(QStringLiteral("conflict"));
    if (enabled && !applicationRoutingAvailable()) return rejectPolicy(QStringLiteral("protocol"));
    if (enabled && applicationDraft_->invalidStoredDraft()) return rejectPolicy(QStringLiteral("corrupt"));
    if (enabled && ((applicationDraft_->mode() == QStringLiteral("include") && enabled_) ||
        (applicationDraft_->mode() == QStringLiteral("exclude") && (inverseEnabled_ || pendingInverse_))))
        return rejectPolicy(QStringLiteral("conflict"));
    if (applicationsEnabled_ == enabled && !enabled && !pendingApplications_ &&
        admissionError_.isEmpty()) return {};
    const auto policy = combinedPolicy(enabled_, inverseEnabled_, enabled, applicationDraft_->mode(),
        applicationDraft_->entries(), inverseDraft_->entries());
    if (!agent::isValidSplitTunnelPolicy(policy)) return rejectPolicy(QStringLiteral("corrupt"));
    const bool newEnable = enabled && !applicationsEnabled_;
    if (newEnable) {
        if (!persistFlag(ApplicationsPendingKey, true)) return rejectPolicy(QStringLiteral("storage"));
        pendingApplications_ = true;
        publishIntentEligibility();
    }
    if (const auto error = admit(policy); !error.isEmpty()) {
        if (newEnable && error != QStringLiteral("admission") && persistFlag(ApplicationsPendingKey, false))
            pendingApplications_ = false;
        return rejectPolicy(error);
    }
    admissionError_.clear();
    if (applicationsEnabled_ != enabled) {
        if (!persistFlag(ApplicationsEnabledKey, enabled)) {
            rollbackAdmission();
            if (admissionError_.isEmpty() && persistFlag(ApplicationsPendingKey, false)) pendingApplications_ = false;
            return rejectPolicy(admissionError_.isEmpty() ? QStringLiteral("storage") : QStringLiteral("admission"));
        }
        applicationsEnabled_ = enabled;
    }
    if (pendingApplications_ && persistFlag(ApplicationsPendingKey, false)) pendingApplications_ = false;
    policyError_.clear();
    resolveAll();
    emit changed();
    return {};
}

QString SplitTunnelController::admit(const agent::SplitTunnelPolicy& policy)
{
    if (!policyAdmission_) return {};
    try {
        const auto error = policyAdmission_(policy);
        if (error.isEmpty()) admittedPolicy_ = policy;
        return error;
    }
    catch (...) { return QStringLiteral("admission"); }
}

QString SplitTunnelController::admitLiveApplications(const agent::SplitTunnelPolicy& policy, const bool recovery) const
{
    try { return (recovery ? liveApplicationPolicyRecoveryAdmission_ : liveApplicationPolicyAdmission_)(policy); }
    // The responsive wait can fail after the worker completed the request.
    catch (...) { return QStringLiteral("pending"); }
}

void SplitTunnelController::holdLiveApplicationPolicyRecovery()
{
    liveApplicationPolicyRecoveryPending_ = true;
    // Keep recovery Connect on the saved snapshot until the service confirms
    // the update and the draft is persisted.
    emit changed();
}

void SplitTunnelController::reconcileLiveApplicationPolicy()
{
    const auto previous = shared_->policy();
    if (applicationSessionActive_ && !applicationConnected_) {
        if (!liveApplicationPolicyRecoveryAdmission_) return;
        // Connect only checks the retained policy. Replay this user's exact
        // pending SetPolicy before trying to bind the updated draft.
        const auto candidate = liveApplicationPolicyRecoveryEdit_.value_or(previous);
        liveApplicationPolicyReplayedOffline_ = true;
        if (!admitLiveApplications(candidate, true).isEmpty()) return;
        if (liveApplicationPolicyRecoveryEdit_) {
            QStringList entries;
            for (const auto& executable : candidate.executables)
                entries.append(QString::fromUtf8(executable.data(), static_cast<qsizetype>(executable.size())));
            if (!applicationDraft_->save(applicationDraft_->mode(), entries)) {
                // Retry the saved policy when the edit could not be persisted.
                liveApplicationPolicyRecoveryEdit_.reset();
                return;
            }
            admissionError_.clear();
            policyError_.clear();
            applicationDraft_->entries_ = std::move(entries);
            applicationDraft_->invalidStoredDraft_ = false;
            liveApplicationPolicyPending_ = candidate;
            emit applicationDraft_->changed();
            return;
        }
    } else if (applicationConnected_) {
        if ((liveApplicationPolicyReplayedOffline_ ||
                !shared_->connectedWithPolicyAfter(previous, applicationPolicyConnectRevision_)) &&
            !admitLiveApplications(previous).isEmpty()) return;
    } else if (!policyAdmission_ || !admit(previous).isEmpty()) {
        return;
    }
    liveApplicationPolicyRecoveryPending_ = false;
    liveApplicationPolicyRecoveryEdit_.reset();
    liveApplicationPolicyReplayedOffline_ = false;
    admissionError_.clear();
    policyError_.clear();
    admittedPolicy_ = previous;
    shared_->set(previous, {}, noIntentReleaseAllowed());
    emit changed();
}

void SplitTunnelController::markLiveApplicationPolicyUncertain()
{
    admissionError_ = policyError_ = QStringLiteral("admission");
    if (applicationRoutingCapabilities_) applicationRoutingCapabilities_->liveApplicationPolicyAvailable = false;
    shared_->set(shared_->policy(), "admission", noIntentReleaseAllowed());
    emit changed();
}

void SplitTunnelController::rollbackAdmission()
{
    if (!policyAdmission_ || !shared_) return;
    if (const auto error = admit(shared_->policy()); !error.isEmpty()) {
        // A failed rollback must prevent another connect from using a snapshot
        // that differs from the service's admitted policy.
        shared_->set(shared_->policy(), "admission", noIntentReleaseAllowed());
        admissionError_ = QStringLiteral("admission");
        policyError_ = QStringLiteral("admission");
        emit changed();
    }
}

void SplitTunnelController::setRuntimePolicyAdmission(PolicyAdmission admission)
{
    if (mutationPending_) {
        deferredCallbacks_.append([this, admission] { setRuntimePolicyAdmission(admission); });
        return;
    }
    if (!beginMutation()) return;
    const auto finish = qScopeGuard([this] { finishMutation(); });
    policyAdmission_ = std::move(admission);
    admittedPolicy_.reset();
    // Binding the runtime lane is observational. Only an explicitly admitted
    // workflow may reconcile or change service policy through this callback.
}

void SplitTunnelController::setPolicyAdmission(PolicyAdmission admission)
{
    if (mutationPending_) {
        deferredCallbacks_.append([this, admission] { setPolicyAdmission(admission); });
        return;
    }
    if (!beginMutation()) return;
    const auto finish = qScopeGuard([this] { finishMutation(); });
    policyAdmission_ = std::move(admission);
    admittedPolicy_.reset();
    if (!policyAdmission_) return;
    if (!shared_ || shared_->validationError() == "corrupt" || shared_->validationError() == "conflict") return;
    // All disabled and no pending intent is explicit full-tunnel intent. A
    // same-principal SetPolicy Off reconciles a guard retained after settings
    // loss. Enabled or crash-pending preferences must retain their selectors.
    // Enabled Exclude also needs explicit startup admission. An unresolved or
    // empty enabled exclusion list still must not authorize an Off release.
    if (!inverseEnabled_ && !applicationsEnabled_ && !noIntentReleaseAllowed() &&
        shared_->policy().mode != agent::SplitTunnelMode::Exclude) return;
    if (const auto error = admit(shared_->policy()); !error.isEmpty()) {
        admissionError_ = error;
        shared_->set(shared_->policy(), error.toStdString(), noIntentReleaseAllowed());
        rejectPolicy(error);
    } else {
        if (pendingInverse_ && !persistFlag(InverseEnabledKey, true)) {
            admissionError_ = QStringLiteral("storage");
            shared_->set(shared_->policy(), "storage", noIntentReleaseAllowed());
            rejectPolicy(admissionError_);
            return;
        }
        if (pendingInverse_ && persistFlag(InversePendingKey, false)) pendingInverse_ = false;
        if (pendingApplications_ && !persistFlag(ApplicationsEnabledKey, true)) {
            admissionError_ = QStringLiteral("storage");
            shared_->set(shared_->policy(), "storage", noIntentReleaseAllowed());
            rejectPolicy(admissionError_);
            return;
        }
        if (pendingApplications_ && persistFlag(ApplicationsPendingKey, false)) pendingApplications_ = false;
        admissionError_.clear();
        policyError_.clear();
        publish();
        emit changed();
    }
}

QStringList SplitTunnelController::entries() const
{
    return entries_;
}

int SplitTunnelController::addressCount() const noexcept
{
    return addressCount_;
}

bool SplitTunnelController::resolving() const noexcept
{
    return pendingLookups_ > 0;
}

QStringList SplitTunnelController::unresolved() const
{
    return unresolved_;
}

QString SplitTunnelController::addEntry(const QString& text)
{
    if (!beginMutation()) return QStringLiteral("busy");
    const auto finish = qScopeGuard([this] { finishMutation(); });
    const QString normalized = normalizeEntry(text);
    if (normalized.isEmpty()) {
        return QStringLiteral("invalid");
    }
    if (const auto prefix = parsePrefix(normalized); prefix && !agent::isValidSplitTunnelPrefix(*prefix)) {
        return QStringLiteral("private");
    }
    if (entries_.contains(normalized)) {
        return QStringLiteral("duplicate");
    }
    if (entries_.size() >= MaximumEntries) {
        return QStringLiteral("limit");
    }
    entries_.append(normalized);
    save();
    resolveAll();
    emit changed();
    return {};
}

void SplitTunnelController::removeEntry(const int index)
{
    if (!beginMutation()) return;
    const auto finish = qScopeGuard([this] { finishMutation(); });
    if (index < 0 || index >= entries_.size()) {
        return;
    }
    entries_.removeAt(index);
    save();
    resolveAll();
    emit changed();
}

void SplitTunnelController::refresh()
{
    if (liveApplicationPolicyRecoveryPending_) {
        if (!beginMutation(true)) return;
        const auto finish = qScopeGuard([this] { finishMutation(); });
        reconcileLiveApplicationPolicy();
        return;
    }
    if (!beginMutation()) { refreshDeferred_ = true; return; }
    const auto finish = qScopeGuard([this] { finishMutation(); });
    resolveAll();
}

bool SplitTunnelController::reset()
{
    return clearStoredSettings(true);
}

bool SplitTunnelController::clearDrafts()
{
    return clearStoredSettings(false);
}

bool SplitTunnelController::clearStoredSettings(const bool includeActivePolicy)
{
    if (!beginMutation()) return false;
    const auto finish = qScopeGuard([this] { finishMutation(); });
    if (includeActivePolicy && routingRulesOwnSnapshot_ && applicationsEnabled_) return false;
    const bool releaseInverse = includeActivePolicy &&
        (inverseEnabled_ || pendingInverse_ || applicationsEnabled_ || pendingApplications_ ||
         policyError_ == QStringLiteral("admission"));
    if (releaseInverse) {
        if (const auto error = admit({}); !error.isEmpty()) {
            rejectPolicy(error);
            return false;
        }
    }
    // Commit both inactive drafts in one settings operation. A failed write
    // must not announce a reset or leave a removal queued to retry.
    auto resetSettings = options_.settingsFile.isEmpty() ? std::make_unique<QSettings>() :
        std::make_unique<QSettings>(options_.settingsFile, QSettings::IniFormat);
    QMap<QString, QVariant> previous;
    resetSettings->beginGroup(QStringLiteral("splitTunnel"));
    for (const auto& key : resetSettings->allKeys()) previous.insert(key, resetSettings->value(key));
    resetSettings->endGroup();
    if (resetSettings->status() != QSettings::NoError || !resetSettings->isWritable()) {
        if (releaseInverse) rollbackAdmission();
        return false;
    }
    if (includeActivePolicy) {
        resetSettings->remove(QStringLiteral("splitTunnel"));
    } else {
        if (!applicationsEnabled_ && !pendingApplications_)
            resetSettings->remove(QStringLiteral("splitTunnel/applicationDraftV1"));
        if (!inverseEnabled_ && !pendingInverse_) resetSettings->remove(QStringLiteral("splitTunnel/inverseDraftV1"));
    }
    resetSettings->sync();
    if (resetSettings->status() != QSettings::NoError) {
        resetSettings->beginGroup(QStringLiteral("splitTunnel"));
        for (auto it = previous.cbegin(); it != previous.cend(); ++it) resetSettings->setValue(it.key(), it.value());
        resetSettings->endGroup();
        resetSettings->sync();
        if (releaseInverse) rollbackAdmission();
        return false;
    }
    const bool clearApplications = includeActivePolicy || (!applicationsEnabled_ && !pendingApplications_);
    const bool applicationChanged = clearApplications && (applicationDraft_->invalidStoredDraft() ||
        applicationDraft_->mode() != QStringLiteral("exclude") || !applicationDraft_->entries().isEmpty());
    const bool clearInverse = includeActivePolicy || (!inverseEnabled_ && !pendingInverse_);
    const bool inverseChanged = clearInverse &&
        (inverseDraft_->invalidStoredDraft() || !inverseDraft_->entries().isEmpty());
    {
        // A synchronous changed listener may edit either draft. Stage both
        // models before notifying, so no later reset erases that new edit.
        const QSignalBlocker applicationSignals(applicationDraft_);
        const QSignalBlocker inverseSignals(inverseDraft_);
        if (clearApplications) applicationDraft_->settingsWereReset();
        if (clearInverse) inverseDraft_->settingsWereReset();
    }
    if (includeActivePolicy) {
        ++generation_;
        cancelLookups();
        enabled_ = false;
        inverseEnabled_ = false;
        pendingInverse_ = false;
        applicationsEnabled_ = false;
        pendingApplications_ = false;
        policyError_.clear();
        admissionError_.clear();
        entries_.clear();
        resolved_.clear();
        unresolved_.clear();
        failedNames_.clear();
        publish();
        emit changed();
    }
    if (applicationChanged) emit applicationDraft_->changed();
    if (inverseChanged) emit inverseDraft_->changed();
    return true;
}

void SplitTunnelController::save()
{
    settings_->setValue(QString::fromLatin1(EnabledKey), enabled_);
    settings_->setValue(QString::fromLatin1(EntriesKey), entries_);
    settings_->sync();
}

void SplitTunnelController::cancelLookups() noexcept
{
    const auto previous = std::exchange(lookups_, QHash<QString, int>{});
    pendingLookups_ = 0;
    for (const auto id : previous) {
        if (id >= 0 && options_.abortLookup) {
            try { options_.abortLookup(id); } catch (...) { }
        }
    }
}

void SplitTunnelController::resolveAll()
{
    // Names resolve here; a lookup answered after a newer pass started is
    // dropped, so an edited list never mixes in stale addresses.
    const std::uint64_t generation = ++generation_;
    cancelLookups();
    unresolved_.clear();
    failedNames_.clear();
    if (inverseEnabled_ || (applicationsEnabled_ && applicationDraft_->mode() == QStringLiteral("include"))) {
        // Only the agent can resolve selected domains, through tunnel DNS.
        // A UI refresh, wake or reconnect must never query the system resolver.
        resolved_.clear();
        publish();
        emit changed();
        return;
    }
    QStringList names;
    for (const QString& entry : entries_) {
        for (const auto& name : lookupNames(entry)) if (!names.contains(name)) names.append(name);
    }
    for (auto found = resolved_.begin(); found != resolved_.end();) {
        if (!names.contains(found.key())) found = resolved_.erase(found);
        else ++found;
    }
    // Auto-connect can use numeric entries immediately while a corporate DNS
    // query is still pending. Previous per-host results remain usable too.
    publish();
    if (generation_ != generation) return;
    pendingLookups_ = static_cast<int>(names.size());
    for (const auto& name : names) lookups_.insert(name, -1);
    QPointer<SplitTunnelController> guard(this);
    for (const QString& name : names) {
        int id = -1;
        try {
            id = options_.lookupHost(name, this, [guard, generation, name](const QHostInfo& info) {
                if (guard) guard->completeLookup(generation, name, info);
            });
        } catch (...) { }
        if (generation_ != generation) return;
        if (lookups_.contains(name)) {
            if (id >= 0) lookups_[name] = id;
            else {
                QHostInfo failed;
                failed.setError(QHostInfo::UnknownError);
                completeLookup(generation, name, failed);
            }
        }
    }
    emit changed();
}

void SplitTunnelController::completeLookup(const std::uint64_t generation,
    const QString& name, const QHostInfo& info)
{
    if (mutationPending_) {
        deferredCallbacks_.append([this, generation, name, info] { completeLookup(generation, name, info); });
        return;
    }
    if (!beginMutation()) return;
    const auto finish = qScopeGuard([this] { finishMutation(); });
    if (generation_ != generation || !lookups_.contains(name)) return;
    lookups_.remove(name);
    --pendingLookups_;
    QList<std::uint32_t> addresses;
    if (info.error() == QHostInfo::NoError) {
        for (const auto& address : info.addresses()) {
            if (address.protocol() != QAbstractSocket::IPv4Protocol) continue;
            const auto numeric = address.toIPv4Address();
            if (agent::isPublicSplitTunnelPrefix({.address = numeric, .length = 32U}) && !addresses.contains(numeric))
                addresses.append(numeric);
            if (static_cast<std::size_t>(addresses.size()) >= agent::MaximumSplitTunnelPrefixes) break;
        }
    }
    if (addresses.isEmpty()) {
        failedNames_.insert(name);
    } else {
        std::sort(addresses.begin(), addresses.end());
        resolved_.insert(name, std::move(addresses));
        failedNames_.remove(name);
    }
    updateUnresolved();
    publish();
    emit changed();
}

void SplitTunnelController::updateUnresolved()
{
    unresolved_.clear();
    for (const auto& entry : entries_) {
        for (const auto& name : lookupNames(entry)) if (failedNames_.contains(name)) {
            unresolved_.append(entry);
            break;
        }
    }
}

agent::SplitTunnelPolicy SplitTunnelController::inversePolicy(const QStringList& entries) const
{
    agent::SplitTunnelPolicy policy;
    policy.mode = agent::SplitTunnelMode::Include;
    for (const auto& entry : entries) {
        const auto subnet = QHostAddress::parseSubnet(entry);
        if (!subnet.first.isNull() && subnet.second > 0) {
            if (subnet.first.protocol() == QAbstractSocket::IPv4Protocol) {
                policy.prefixes.push_back({.address = subnet.first.toIPv4Address(),
                    .length = static_cast<std::uint8_t>(subnet.second)});
            } else {
                agent::SplitTunnelIpv6Prefix prefix;
                const auto bytes = subnet.first.toIPv6Address();
                std::copy(bytes.c, bytes.c + 16, prefix.address.begin());
                prefix.length = static_cast<std::uint8_t>(subnet.second);
                policy.ipv6Prefixes.push_back(prefix);
            }
        } else {
            policy.domains.push_back(entry.toStdString());
        }
    }
    // Redundant narrower entries stay in the editor but do not produce
    // overlapping selectors in the service contract.
    std::sort(policy.prefixes.begin(), policy.prefixes.end(), [](const auto& left, const auto& right) {
        return left.length != right.length ? left.length < right.length : left.address < right.address;
    });
    std::vector<agent::SplitTunnelPrefix> ipv4;
    for (const auto& prefix : policy.prefixes) {
        if (!std::ranges::any_of(ipv4, [&prefix](const auto& wider) {
            return (prefix.address & maskOf(wider.length)) == wider.address;
        })) ipv4.push_back(prefix);
    }
    policy.prefixes = std::move(ipv4);
    std::sort(policy.ipv6Prefixes.begin(), policy.ipv6Prefixes.end(), [](const auto& left, const auto& right) {
        return left.length != right.length ? left.length < right.length : left.address < right.address;
    });
    std::vector<agent::SplitTunnelIpv6Prefix> ipv6;
    for (const auto& prefix : policy.ipv6Prefixes) {
        if (!std::ranges::any_of(ipv6, [&prefix](const auto& wider) {
            for (int index = 0; index < 16; ++index) {
                const int bits = (std::min)(8, static_cast<int>(wider.length) - index * 8);
                if (bits <= 0) break;
                const auto mask = static_cast<std::uint8_t>(0xffU << (8 - bits));
                if ((prefix.address[index] & mask) != wider.address[index]) return false;
            }
            return true;
        })) ipv6.push_back(prefix);
    }
    policy.ipv6Prefixes = std::move(ipv6);
    std::sort(policy.domains.begin(), policy.domains.end(), [](const auto& left, const auto& right) {
        return left.size() != right.size() ? left.size() < right.size() : left < right;
    });
    std::vector<std::string> domains;
    for (const auto& domain : policy.domains) {
        if (!std::ranges::any_of(domains, [&domain](const auto& wider) {
            return domain == wider || (domain.size() > wider.size() &&
                domain.ends_with("." + wider));
        })) domains.push_back(domain);
    }
    policy.domains = std::move(domains);
    return policy;
}

agent::SplitTunnelPolicy SplitTunnelController::combinedPolicy(const bool exclusions, const bool inverse,
    const bool applications, const QString& applicationsMode, const QStringList& executables,
    const QStringList& inverseEntries, const QStringList* exclusionEntries) const
{
    const auto& exclusionsSource = exclusionEntries ? *exclusionEntries : entries_;
    agent::SplitTunnelPolicy policy;
    if (inverse) policy = inversePolicy(inverseEntries);
    if (!inverse && exclusions) {
        // Keep the suffix itself as the authority. Independent QHostInfo
        // snapshots can differ from the answer used by an application's next
        // connection (CDNs, split DNS, reconnect); the agent publishes the
        // exact answer before returning it to the Windows resolver.
        policy.domains = inversePolicy(exclusionsSource).domains;
        std::vector<agent::SplitTunnelPrefix> prefixes;
        for (const QString& entry : exclusionsSource) {
            if (const auto prefix = parsePrefix(entry)) {
                prefixes.push_back(*prefix);
            }
        }
        // Routable only; a network swallows the addresses inside it.
        std::erase_if(prefixes, [](const auto& prefix) { return !agent::isValidSplitTunnelPrefix(prefix); });
        std::sort(prefixes.begin(), prefixes.end(), [](const auto& left, const auto& right) {
            return left.length != right.length ? left.length < right.length : left.address < right.address;
        });
        std::vector<agent::SplitTunnelPrefix> kept;
        for (const auto& prefix : prefixes) {
            const bool covered = std::ranges::any_of(kept, [&prefix](const auto& wider) {
                return (prefix.address & maskOf(wider.length)) == wider.address;
            });
            if (!covered && kept.size() < agent::MaximumSplitTunnelPrefixes) {
                kept.push_back(prefix);
            }
        }
        if (!kept.empty() || !policy.domains.empty()) {
            policy.mode = agent::SplitTunnelMode::Exclude;
            policy.prefixes = std::move(kept);
        }
    }
    if (applications) {
        const auto mode = applicationsMode == QStringLiteral("include")
            ? agent::SplitTunnelMode::Include : agent::SplitTunnelMode::Exclude;
        policy.mode = mode;
        policy.applicationsMode = mode;
        for (const auto& executable : executables) policy.executables.push_back(executable.toUtf8().toStdString());
    }
    return policy;
}

QString SplitTunnelController::agentPolicyError(const agent::LocalAgentError error)
{
    switch (error) {
    case agent::LocalAgentError::None:
        return {};
    case agent::LocalAgentError::CapabilityUnavailable:
    case agent::LocalAgentError::ProtocolVersionMismatch:
        return QStringLiteral("capability");
    case agent::LocalAgentError::RoutingRuleNetworkUnsupported:
        return QStringLiteral("routing_rule_network_unsupported");
    case agent::LocalAgentError::RoutingRulesApplyFailed:
        return QStringLiteral("routing_rules_apply_failed");
    case agent::LocalAgentError::RoutingRulesRollbackFailed:
        return QStringLiteral("routing_rules_rollback_failed");
    default:
        return QStringLiteral("admission");
    }
}

void SplitTunnelController::holdStoredRoutingRules()
{
    routingRulesOwnSnapshot_ = true;
    if (shared_) shared_->set(shared_->policy(), "admission", noIntentReleaseAllowed());
}

QString SplitTunnelController::publishRoutingRules(std::optional<agent::SplitTunnelPolicy> rules,
    const bool connected, agent::ILocalAgentClient* const client)
{
    if (!beginMutation()) return QStringLiteral("busy");
    const auto finish = qScopeGuard([this] { finishMutation(); });
    if (enabled_ || inverseEnabled_ || pendingInverse_ || pendingApplications_) return QStringLiteral("conflict");
    if (connected && !shared_) return QStringLiteral("admission");
    if (!connected && applicationsEnabled_ && applicationDraft_->invalidStoredDraft())
        return QStringLiteral("corrupt");
    auto policy = connected ? shared_->policy() :
        combinedPolicy(false, false, applicationsEnabled_, applicationDraft_->mode(),
            applicationDraft_->entries(), inverseDraft_->entries());
    // Preserve the selector set admitted for this session. The saved app
    // draft is only the source when preparing a disconnected policy.
    if (policy.mode != policy.applicationsMode || !policy.prefixes.empty() ||
        !policy.ipv6Prefixes.empty() || !policy.domains.empty()) return QStringLiteral("conflict");
    policy.routingRulesEnabled = false;
    policy.routingFinal = agent::RoutingRuleAction::Proxy;
    policy.routingRules.clear();
    if (rules) {
        policy.routingRulesEnabled = rules->routingRulesEnabled;
        policy.routingFinal = rules->routingFinal;
        policy.routingRules = std::move(rules->routingRules);
    }
    if (!agent::isValidSplitTunnelPolicy(policy)) return QStringLiteral("corrupt");

    QString error;
    if (!connected && !applicationsEnabled_) {
        error = admit(policy);
    } else if (!client) {
        error = QStringLiteral("admission");
    } else {
        try {
            error = runAgentCall([&] {
                const auto capabilities = client->capabilities();
                if (!capabilities.available)
                    return capabilities.admissionError == agent::LocalAgentError::None
                        ? QStringLiteral("admission") : agentPolicyError(capabilities.admissionError);
                if (capabilities.liveRoutingRulesAdmissionError != agent::LocalAgentError::None)
                    return agentPolicyError(capabilities.liveRoutingRulesAdmissionError);
                if (!capabilities.liveRoutingRulesAvailable)
                    return connected ? QStringLiteral("disconnect") : QStringLiteral("capability");
                return agentPolicyError(client->setSplitTunnelPolicy(policy).error);
            });
        } catch (...) {
            error = QStringLiteral("admission");
        }
    }
    if (!error.isEmpty()) {
        if ((!connected || error == QStringLiteral("routing_rules_rollback_failed")) && shared_) {
            routingRulesOwnSnapshot_ = true;
            shared_->set(shared_->policy(), error.toStdString(), noIntentReleaseAllowed());
        }
        return error;
    }

    const bool liveApplicationContextChanged = connected &&
        shared_->policy().routingRulesEnabled != policy.routingRulesEnabled;
    admittedPolicy_ = policy;
    admissionError_.clear();
    policyError_.clear();
    routingRulesOwnSnapshot_ = policy.routingRulesEnabled;
    addressCount_ = static_cast<int>(policy.prefixes.size() + policy.ipv6Prefixes.size());
    // The agent already updated the owned session. policyUpdated would
    // schedule the legacy split-policy Stop/Connect workflow.
    if (shared_) shared_->set(std::move(policy), {}, noIntentReleaseAllowed());
    if (liveApplicationContextChanged) {
        if (applicationRoutingCapabilities_) applicationRoutingCapabilities_->liveApplicationPolicyAvailable = false;
        emit changed();
        emit liveApplicationPolicyContextChanged();
    }
    return {};
}

agent::SplitTunnelPolicy SplitTunnelController::currentPolicy() const
{
    return combinedPolicy(enabled_, inverseEnabled_, applicationsEnabled_, applicationDraft_->mode(),
        applicationDraft_->entries(), inverseDraft_->entries());
}

QString SplitTunnelController::combinedPolicyError(const agent::SplitTunnelPolicy& policy) const
{
    if ((inverseEnabled_ && enabled_) || (applicationsEnabled_ &&
        ((applicationDraft_->mode() == QStringLiteral("include") && enabled_) ||
         (applicationDraft_->mode() == QStringLiteral("exclude") && inverseEnabled_)))) return QStringLiteral("conflict");
    if ((inverseEnabled_ && inverseDraft_->invalidStoredDraft()) ||
        (applicationsEnabled_ && applicationDraft_->invalidStoredDraft()) ||
        !agent::isValidSplitTunnelPolicy(policy)) return QStringLiteral("corrupt");
    return admissionError_;
}

void SplitTunnelController::publish()
{
    if (routingRulesOwnSnapshot_ || liveApplicationPolicyRecoveryPending_) return;
    auto policy = currentPolicy();
    QString error = combinedPolicyError(policy);
    if ((inverseEnabled_ || applicationsEnabled_ || noIntentReleaseAllowed() ||
            (enabled_ && policy.mode == agent::SplitTunnelMode::Exclude)) &&
        policyAdmission_ && admittedPolicy_ != policy &&
        error != QStringLiteral("corrupt") && error != QStringLiteral("conflict")) {
        if (const auto rejected = admit(policy); !rejected.isEmpty()) {
            admissionError_ = rejected;
            policyError_ = rejected;
            if (shared_) shared_->set(shared_->policy(), rejected.toStdString(), noIntentReleaseAllowed());
            emit changed();
            return;
        }
        admissionError_.clear();
        policyError_.clear();
        error.clear();
    }
    if (!error.isEmpty()) policyError_ = error;
    addressCount_ = static_cast<int>(policy.prefixes.size() + policy.ipv6Prefixes.size());
    if (shared_ && (shared_->policy() != policy || shared_->validationError() != error.toStdString())) {
        shared_->set(std::move(policy), error.toStdString(), noIntentReleaseAllowed());
        emit policyUpdated();
    }
}

} // namespace devour::app
