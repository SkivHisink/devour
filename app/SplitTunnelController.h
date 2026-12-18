#pragma once

#include "app/SplitTunnelSettings.h"
#include "app/ApplicationSplitDraft.h"
#include "app/InverseSplitDraft.h"

#include <QByteArray>
#include <QHash>
#include <QHostInfo>
#include <QList>
#include <QObject>
#include <QSettings>
#include <QString>
#include <QStringList>
#include <QSet>
#include <QTimer>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>

namespace devour::app {

struct SplitTunnelControllerOptions {
    // Empty selects the normal per-user QSettings store. Tests provide a
    // private INI file so no installed preferences are read or changed.
    QString settingsFile;
    using LookupCallback = std::function<void(const QHostInfo&)>;
    // Completion runs on context's thread. The default is asynchronous Qt
    // host lookup; injected resolvers must preserve that callback contract.
    std::function<int(const QString&, QObject* context, LookupCallback)> lookupHost;
    std::function<void(int)> abortLookup;
};

// Local destination policies. Domain suffixes in both directions are sent
// unchanged to the capable agent for answer-driven DNS/route publication.
// Qt lookups supply editor diagnostics only; their IPs grant no bypass.
struct RuntimeSplitPolicyDraft {
    QByteArray expectedFingerprint;
    bool exclusionsEnabled{false};
    bool inverseEnabled{false};
    bool applicationsEnabled{false};
    QStringList exclusionEntries;
    QStringList inverseEntries;
    QString applicationMode{QStringLiteral("exclude")};
    QStringList applicationEntries;
};

class SplitTunnelController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool available READ available CONSTANT)
    Q_PROPERTY(bool enabled READ enabled WRITE setEnabled NOTIFY changed)
    Q_PROPERTY(bool inverseEnabled READ inverseEnabled NOTIFY changed)
    Q_PROPERTY(bool applicationsEnabled READ applicationsEnabled NOTIFY changed)
    Q_PROPERTY(bool applicationsRecoveryNeeded READ applicationsRecoveryNeeded NOTIFY changed)
    Q_PROPERTY(bool applicationRoutingAvailable READ applicationRoutingAvailable NOTIFY changed)
    Q_PROPERTY(bool liveApplicationPolicyAvailable READ liveApplicationPolicyAvailable NOTIFY changed)
    Q_PROPERTY(bool liveApplicationPolicyRecoveryPending READ liveApplicationPolicyRecoveryPending NOTIFY changed)
    Q_PROPERTY(QString applicationProtocol READ applicationProtocol NOTIFY changed)
    Q_PROPERTY(QString policyError READ policyError NOTIFY changed)
    Q_PROPERTY(bool inverseRecoveryNeeded READ inverseRecoveryNeeded NOTIFY changed)
    Q_PROPERTY(QStringList entries READ entries NOTIFY changed)
    Q_PROPERTY(int addressCount READ addressCount NOTIFY changed)
    Q_PROPERTY(bool resolving READ resolving NOTIFY changed)
    Q_PROPERTY(bool mutationPending READ mutationPending NOTIFY mutationPendingChanged)
    Q_PROPERTY(QStringList unresolved READ unresolved NOTIFY changed)
    Q_PROPERTY(QObject* applicationDraft READ applicationDraft CONSTANT)
    Q_PROPERTY(QObject* inverseDraft READ inverseDraft CONSTANT)

public:
    // Entries kept at most; each name may resolve to several addresses.
    static constexpr int MaximumEntries = 100;

    explicit SplitTunnelController(
        std::shared_ptr<SplitTunnelSettings> settings, QObject* parent = nullptr);
    SplitTunnelController(std::shared_ptr<SplitTunnelSettings> settings,
        SplitTunnelControllerOptions options, QObject* parent = nullptr);
    ~SplitTunnelController() override;

    // Additive admitted-runtime bulk transaction. Existing GUI methods and
    // their notification order retain their current implementation.
    [[nodiscard]] static QString canonicalExclusionEntry(const QString& text);
    [[nodiscard]] RuntimeSplitPolicyDraft runtimeDraftSnapshot() const;
    [[nodiscard]] QByteArray runtimeDraftFingerprint() const;
    [[nodiscard]] QString applyRuntimeDraft(const RuntimeSplitPolicyDraft& draft,
        const std::function<bool()>& currentAdmission);
    [[nodiscard]] bool available() const noexcept;
    [[nodiscard]] bool enabled() const noexcept;
    void setEnabled(bool enabled);
    [[nodiscard]] bool inverseEnabled() const noexcept { return inverseEnabled_; }
    [[nodiscard]] QString policyError() const { return policyError_; }
    [[nodiscard]] bool inverseRecoveryNeeded() const noexcept
    { return pendingInverse_ || admissionError_ == QStringLiteral("admission") || policyError_ == QStringLiteral("admission"); }
    Q_INVOKABLE QString requestExclusionsEnabled(bool enabled);
    Q_INVOKABLE QString requestInverseEnabled(bool enabled);
    [[nodiscard]] bool applicationsEnabled() const noexcept { return applicationsEnabled_; }
    [[nodiscard]] bool applicationsRecoveryNeeded() const noexcept
    { return pendingApplications_ || (applicationsEnabled_ && !admissionError_.isEmpty()); }
    [[nodiscard]] bool applicationRoutingAvailable() const noexcept;
    [[nodiscard]] bool liveApplicationPolicyAvailable() const noexcept;
    [[nodiscard]] bool liveApplicationPolicyRecoveryPending() const noexcept
    { return liveApplicationPolicyRecoveryPending_; }
    [[nodiscard]] QString applicationProtocol() const { return applicationProtocol_; }
    void setApplicationProtocol(QString protocol);
    void setApplicationRoutingCapabilities(agent::LocalAgentCapabilities capabilities);
    Q_INVOKABLE QString requestApplicationsEnabled(bool enabled);
    using PolicyAdmission = std::function<QString(const agent::SplitTunnelPolicy&)>;
    void setApplicationConnectionState(bool sessionActive, bool connected);
    void setLiveApplicationPolicyAdmission(PolicyAdmission admission, PolicyAdmission recoveryAdmission = {});
    void setPolicyAdmission(PolicyAdmission admission);
    // Runtime binding never performs startup reconciliation or calls admit.
    void setRuntimePolicyAdmission(PolicyAdmission admission);
    [[nodiscard]] QStringList entries() const;
    [[nodiscard]] int addressCount() const noexcept;
    [[nodiscard]] bool resolving() const noexcept;
    [[nodiscard]] bool mutationPending() const noexcept { return mutationPending_ || liveApplicationPolicyRecoveryPending_; }
    [[nodiscard]] QStringList unresolved() const;
    [[nodiscard]] QObject* applicationDraft() const noexcept { return applicationDraft_; }
    [[nodiscard]] QObject* inverseDraft() const noexcept { return inverseDraft_; }

    // "" when added; otherwise "invalid", "private", "duplicate" or "limit".
    Q_INVOKABLE QString addEntry(const QString& text);
    Q_INVOKABLE void removeEntry(int index);
    Q_INVOKABLE void refresh();
    Q_INVOKABLE bool reset();
    // Clear inactive preferences; preserve the inverse list while it is active.
    Q_INVOKABLE bool clearDrafts();

    // Accept only an acknowledged rules snapshot for subsequent Connect and
    // Prepare operations. A null policy restores the plain connection policy.
    void holdStoredRoutingRules();
    QString publishRoutingRules(std::optional<agent::SplitTunnelPolicy> rules,
        bool connected, agent::ILocalAgentClient* client);
    [[nodiscard]] static QString agentPolicyError(agent::LocalAgentError error);

signals:
    void changed();
    void mutationPendingChanged();
    void liveApplicationPolicyContextChanged();
    // shared settings already contain the complete canonical snapshot. This
    // signal never implies service admission or a successful route update.
    void policyUpdated();

private:
    [[nodiscard]] bool beginMutation(bool allowPolicyRecovery = false);
    void finishMutation();
    bool clearStoredSettings(bool includeActivePolicy);
    void save();
    void resolveAll();
    void cancelLookups() noexcept;
    void completeLookup(std::uint64_t generation, const QString& name, const QHostInfo& info);
    void updateUnresolved();
    void publish();
    [[nodiscard]] bool persistFlag(const char* key, bool enabled);
    QString rejectPolicy(QString error);
    [[nodiscard]] agent::SplitTunnelPolicy inversePolicy(const QStringList& entries) const;
    [[nodiscard]] agent::SplitTunnelPolicy combinedPolicy(bool exclusions, bool inverse,
        bool applications, const QString& applicationsMode, const QStringList& executables,
        const QStringList& inverseEntries, const QStringList* exclusionEntries = nullptr) const;
    [[nodiscard]] agent::SplitTunnelPolicy currentPolicy() const;
    [[nodiscard]] QString combinedPolicyError(const agent::SplitTunnelPolicy& policy) const;
    [[nodiscard]] QString admit(const agent::SplitTunnelPolicy& policy);
    [[nodiscard]] QString admitLiveApplications(const agent::SplitTunnelPolicy& policy, bool recovery = false) const;
    void holdLiveApplicationPolicyRecovery();
    void reconcileLiveApplicationPolicy();
    void markLiveApplicationPolicyUncertain();
    void rollbackAdmission();
    [[nodiscard]] bool noIntentReleaseAllowed() const noexcept;
    void publishIntentEligibility();
    void updateAdmissionRetry();

    bool routingRulesOwnSnapshot_{false};
    std::shared_ptr<SplitTunnelSettings> shared_;
    std::unique_ptr<QSettings> settings_;
    ApplicationSplitDraft* applicationDraft_{nullptr};
    InverseSplitDraft* inverseDraft_{nullptr};
    SplitTunnelControllerOptions options_;
    bool enabled_{false};
    bool mutationPending_{false};
    bool refreshDeferred_{false};
    QList<std::function<void()>> deferredCallbacks_;
    bool inverseEnabled_{false};
    bool pendingInverse_{false};
    bool applicationsEnabled_{false};
    bool pendingApplications_{false};
    bool applicationSessionActive_{false};
    bool applicationConnected_{false};
    bool liveApplicationPolicyRecoveryPending_{false};
    bool liveApplicationPolicyReplayedOffline_{false};
    std::uint64_t applicationConnectionGeneration_{0U};
    std::uint64_t applicationPolicyConnectRevision_{0U};
    QString applicationProtocol_;
    std::optional<agent::LocalAgentCapabilities> applicationRoutingCapabilities_;
    QString policyError_;
    QString admissionError_;
    PolicyAdmission policyAdmission_;
    PolicyAdmission liveApplicationPolicyAdmission_;
    PolicyAdmission liveApplicationPolicyRecoveryAdmission_;
    std::optional<agent::SplitTunnelPolicy> liveApplicationPolicyPending_;
    std::optional<agent::SplitTunnelPolicy> liveApplicationPolicyRecoveryEdit_;
    std::optional<agent::SplitTunnelPolicy> admittedPolicy_;
    QStringList entries_;
    // Actual queried host -> last usable public IPv4 addresses (host order).
    // Apex and www lookups retain their own cache on partial failures.
    QHash<QString, QList<std::uint32_t>> resolved_;
    QHash<QString, int> lookups_;
    QSet<QString> failedNames_;
    QStringList unresolved_;
    int pendingLookups_{0};
    int addressCount_{0};
    std::uint64_t generation_{0U};
    QTimer refreshTimer_;
    QTimer admissionRetryTimer_;
};

} // namespace devour::app
