#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/RoutingRulesCodec.h"
#include "agent/TrafficJournal.h"

#include <QObject>
#include <QPointer>
#include <QSettings>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QUrl>
#include <QVariantList>
#include <QVariantMap>

#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace devour::app {

class SplitTunnelController;
class SplitTunnelSettings;

// Device routing rules + traffic journal for QML (ROADMAP 18/19).
// Rules are stored per user and become the connection policy through the
// split-tunnel controller; the journal is read from the service on demand.
class RoutingRulesController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool available READ available CONSTANT)
    Q_PROPERTY(bool enabled READ enabled NOTIFY changed)
    Q_PROPERTY(QString preset READ preset NOTIFY changed)
    Q_PROPERTY(QString finalAction READ finalAction NOTIFY changed)
    Q_PROPERTY(QVariantList rules READ rules NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(bool protocolSupported READ protocolSupported NOTIFY changed)
    Q_PROPERTY(bool reconnectRequired READ reconnectRequired NOTIFY changed)
    Q_PROPERTY(bool applyPending READ applyPending NOTIFY changed)
    Q_PROPERTY(qulonglong appliedRevision READ appliedRevision NOTIFY changed)
    // The selected protocol is WireGuard/AmneziaWG on Windows: TCP- or
    // UDP-only rules work there only for Block.
    Q_PROPERTY(bool nativeTunnel READ nativeTunnel NOTIFY changed)
    Q_PROPERTY(bool journalAvailable READ journalAvailable CONSTANT)
    Q_PROPERTY(bool journalEnabled READ journalEnabled NOTIFY journalChanged)
    Q_PROPERTY(QVariantList journal READ journal NOTIFY journalChanged)
    Q_PROPERTY(QString journalState READ journalState NOTIFY journalChanged)
    Q_PROPERTY(QString journalError READ journalError NOTIFY journalChanged)

public:
    using ClientFactory = std::function<std::unique_ptr<agent::ILocalAgentClient>()>;
    using ConnectedProbe = std::function<bool()>;
    // Binds the connection policy (nullopt = rules off); false = not stored.
    using Publisher = std::function<bool(const std::optional<agent::SplitTunnelPolicy>&)>;

    RoutingRulesController(SplitTunnelController* split, ClientFactory journalClient,
        ConnectedProbe connected, QObject* parent = nullptr);
    // Platforms without the Windows split controller (Linux): rules are the
    // only connection policy and go straight to the shared Connect snapshot.
    RoutingRulesController(std::shared_ptr<SplitTunnelSettings> sink, ClientFactory journalClient,
        ConnectedProbe connected, QObject* parent = nullptr);
    // Android: the VPN process reads the published rules at engine start.
    RoutingRulesController(Publisher publisher, ClientFactory journalClient,
        ConnectedProbe connected, QObject* parent = nullptr);

    [[nodiscard]] bool available() const noexcept { return split_ != nullptr || static_cast<bool>(publisher_); }
    [[nodiscard]] bool enabled() const noexcept { return enabled_; }
    [[nodiscard]] QString preset() const { return preset_; }
    [[nodiscard]] QString finalAction() const;
    [[nodiscard]] QVariantList rules() const;
    // The names of the rules that reach the policy, in order: u<N> in the
    // journal of a connection that uses them is entry N - 1 ("" = no name).
    [[nodiscard]] QStringList activeRuleNames() const;
    [[nodiscard]] QString error() const { return error_; }
    [[nodiscard]] bool protocolSupported() const noexcept { return protocolSupported_; }
    [[nodiscard]] bool reconnectRequired() const noexcept { return reconnectRequired_; }
    [[nodiscard]] bool applyPending() const noexcept { return publicationQueued_ || publishing_; }
    [[nodiscard]] qulonglong appliedRevision() const noexcept { return appliedRevision_; }
    [[nodiscard]] bool nativeTunnel() const noexcept { return nativeTunnel_ && !applicationCapture_; }
    [[nodiscard]] bool journalAvailable() const noexcept { return static_cast<bool>(journalFactory_); }
    [[nodiscard]] bool journalEnabled() const noexcept { return journalEnabled_; }
    [[nodiscard]] QVariantList journal() const { return journal_; }
    [[nodiscard]] QString journalState() const;
    [[nodiscard]] QString journalError() const { return journalError_; }

    // The connection policy while rules are on; nothing otherwise.
    [[nodiscard]] std::optional<agent::SplitTunnelPolicy> policy() const;
    void setProtocol(const QString& protocol);
    void connectionChanged();
    // Rules the service has not answered for yet hold back every Connect.
    // Retried by a timer and right before a Connect is issued.
    void retryPublication();
    // The service has not answered for the saved rules: no connection uses them.
    [[nodiscard]] bool publicationUnanswered() const { return publicationUnanswered_; }

    // Every mutator returns "" or a stable error code for the UI.
    Q_INVOKABLE QString setEnabled(bool enabled);
    Q_INVOKABLE QString applyPreset(const QString& id);
    Q_INVOKABLE QString setFinalAction(const QString& action);
    // network: "any" (TCP and UDP), "tcp" or "udp". name: what the list shows
    // for the rule; a named rule is a folder that journal rows can join.
    Q_INVOKABLE QString addRule(const QString& action, const QString& matchers,
        const QString& network = QStringLiteral("any"), const QString& name = {});
    // Editing keeps the rule's name: renameRule changes it.
    Q_INVOKABLE QString updateRule(int index, const QString& action, const QString& matchers,
        const QString& network = QStringLiteral("any"));
    Q_INVOKABLE QString renameRule(int index, const QString& name);
    Q_INVOKABLE QString removeRule(int index);
    // One entry out of a rule. The last entry goes only with the rule itself.
    Q_INVOKABLE QString removeMatcher(int index, const QString& matcher);
    Q_INVOKABLE QString moveRule(int from, int to);
    // Journal rows into one rule: the rule at `folder`, or with folder < 0 the
    // first rule called `name` with this action for TCP and UDP that has room,
    // made first in the list when there is none. A target joins once; it leaves the turned-on
    // rules with another action that it covers, so the newest choice decides.
    // Returns {error, added, moved, folder (its index after the change)}.
    Q_INVOKABLE QVariantMap addTargetsToFolder(const QStringList& targets, int folder, const QString& name,
        const QString& action);
    // Override one journal hostname or address without moving existing entries.
    // Returns the same fields as addTargetsToFolder.
    Q_INVOKABLE QVariantMap applyJournalQuickAction(const QString& target, const QString& name, const QString& action,
        const QString& destination = {});
    // Rules the journal added before folders existed: turned on, without a name,
    // one site or address for TCP and UDP. Each joins the folder `folderNames`
    // gives for its action, but never passes a rule with another action that may
    // match the same connection, so every connection keeps its path; a second
    // folder is made where that blocks the first. apply = false only counts.
    // Returns {error, gathered, folders, left}.
    Q_INVOKABLE QVariantMap gatherSingleRules(const QVariantMap& folderNames, bool apply = true);
    // A rule that is turned off stays in the list (and in exports, marked
    // "enabled": false) but never reaches the connection policy.
    Q_INVOKABLE QString setRuleEnabled(int index, bool enabled);
    Q_INVOKABLE QVariantMap importJson(const QString& text);
    Q_INVOKABLE QString exportJson() const;
    // File variants of import/export for the page's file dialogs.
    Q_INVOKABLE QVariantMap importFromFile(const QUrl& file);
    Q_INVOKABLE QString exportToFile(const QUrl& file) const;
    Q_INVOKABLE QString validateMatchers(const QString& matchers) const;
    // For the full reset of the application: no rules, nothing stored and the
    // journal off. The policy follows like after any edit: applyPending, error.
    Q_INVOKABLE bool reset();

    Q_INVOKABLE void setJournalEnabled(bool enabled);
    // Follow the service closely while the journal page is visible. With the
    // page closed a recording journal is still read, only less often.
    Q_INVOKABLE void setJournalActive(bool active);
    Q_INVOKABLE void clearJournal();
    Q_INVOKABLE void refreshJournal();

signals:
    void changed();
    void journalChanged();

private:
    QString commit(agent::RoutingRulesDocument document, QString preset, std::optional<bool> enabled);
    // As above, with the per-rule on/off flags and names that belong to `document`.
    QString commit(agent::RoutingRulesDocument document, std::vector<bool> disabled, std::vector<QString> names,
        QString preset, std::optional<bool> enabled);
    // The rules that reach the policy: turned-off rules removed.
    [[nodiscard]] agent::RoutingRulesDocument effectiveDocument() const;
    [[nodiscard]] QString requestPublication();
    [[nodiscard]] QString settlePublication();
    [[nodiscard]] QString publish(const std::optional<agent::SplitTunnelPolicy>& next);
    // The names a journal row's rule had when it decided: "" when it has none
    // or it is not certain which rules were in use at that moment.
    [[nodiscard]] QString journalRuleName(const std::string& rule, qint64 time) const;
    void startNaming(QStringList names);
    [[nodiscard]] std::optional<QStringList> stopNaming();
    void applyQueuedPublication();
    [[nodiscard]] bool liveSession() const;
    void load();
    void save();
    void initializeJournalTimers();
    void updateJournalTimer();
    void pollJournal();
    bool expireJournalRows();
    [[nodiscard]] static std::optional<agent::RoutingRuleAction> actionFromString(const QString& action);
    [[nodiscard]] static QString actionToString(agent::RoutingRuleAction action);
    [[nodiscard]] static std::optional<agent::RoutingRuleNetwork> networkFromString(const QString& network);
    [[nodiscard]] static QString networkToString(agent::RoutingRuleNetwork network);
    [[nodiscard]] static std::optional<agent::RoutingRule> parseRule(const QString& action, const QString& matchers,
        QString* error, const QString& network = QStringLiteral("any"));

    QPointer<SplitTunnelController> split_;
    Publisher publisher_;
    std::optional<std::optional<agent::SplitTunnelPolicy>> published_;
    ClientFactory journalFactory_;
    ConnectedProbe connected_;
    std::unique_ptr<agent::ILocalAgentClient> liveClient_;
    std::unique_ptr<agent::ILocalAgentClient> journalClient_;
    std::unique_ptr<QSettings> settings_;
    agent::RoutingRulesDocument document_;
    // One flag per rule in document_.rules: true = turned off.
    std::vector<bool> disabled_;
    // One name per rule in document_.rules, "" = none. Stored and exported as
    // the rule's Xray ruleTag; the policy never sees it.
    std::vector<QString> names_;
    // What u<N> meant and when, for rows still in the journal. No entry covers
    // the time in which the service was changing the rules.
    struct NamedRules {
        qint64 from{0};
        std::optional<qint64> to;
        QStringList names;
    };
    std::vector<NamedRules> namedRules_;
    QString preset_{QStringLiteral("all-vpn")};
    bool enabled_{false};
    QString error_;
    bool protocolSupported_{true};
    bool reconnectRequired_{false};
    bool wasConnected_{false};
    bool publicationQueued_{false};
    bool publishing_{false};
    bool publicationUncertain_{false};
    qulonglong appliedRevision_{0U};
    QTimer publicationTimer_;
    QTimer publicationRetryTimer_;
    int publicationRetryDelay_{0};
    bool publicationUnanswered_{false};
    bool nativeTunnel_{false};
    bool applicationCapture_{false};
    bool journalEnabled_{false};
    bool journalActive_{false};
    bool journalBusy_{false};
    bool journalDisablePending_{false};
    std::uint64_t journalSince_{0U};
    std::uint64_t journalGeneration_{0U};
    std::uint64_t journalNextSequence_{0U};
    QVariantList journal_;
    agent::TrafficJournalState journalState_{agent::TrafficJournalState::Off};
    QString journalError_;
    QTimer journalTimer_;
    QTimer journalExpiryTimer_;
};

} // namespace devour::app
