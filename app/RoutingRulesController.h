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
#include <QVariantList>
#include <QVariantMap>

#include <functional>
#include <memory>
#include <optional>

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
    Q_PROPERTY(bool journalAvailable READ journalAvailable CONSTANT)
    Q_PROPERTY(bool journalEnabled READ journalEnabled NOTIFY journalChanged)
    Q_PROPERTY(QVariantList journal READ journal NOTIFY journalChanged)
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
    ~RoutingRulesController() override;

    [[nodiscard]] bool available() const noexcept { return split_ != nullptr || static_cast<bool>(publisher_); }
    [[nodiscard]] bool enabled() const noexcept { return enabled_; }
    [[nodiscard]] QString preset() const { return preset_; }
    [[nodiscard]] QString finalAction() const;
    [[nodiscard]] QVariantList rules() const;
    [[nodiscard]] QString error() const { return error_; }
    [[nodiscard]] bool protocolSupported() const noexcept { return protocolSupported_; }
    [[nodiscard]] bool reconnectRequired() const noexcept { return reconnectRequired_; }
    [[nodiscard]] bool journalAvailable() const noexcept { return static_cast<bool>(journalFactory_); }
    [[nodiscard]] bool journalEnabled() const noexcept { return journalEnabled_; }
    [[nodiscard]] QVariantList journal() const { return journal_; }
    [[nodiscard]] QString journalError() const { return journalError_; }

    // The connection policy while rules are on; nothing otherwise.
    [[nodiscard]] std::optional<agent::SplitTunnelPolicy> policy() const;
    void setProtocol(const QString& protocol);
    void connectionChanged();

    // Every mutator returns "" or a stable error code for the UI.
    Q_INVOKABLE QString setEnabled(bool enabled);
    Q_INVOKABLE QString applyPreset(const QString& id);
    Q_INVOKABLE QString setFinalAction(const QString& action);
    Q_INVOKABLE QString addRule(const QString& action, const QString& matchers);
    Q_INVOKABLE QString updateRule(int index, const QString& action, const QString& matchers);
    Q_INVOKABLE QString removeRule(int index);
    Q_INVOKABLE QString moveRule(int from, int to);
    // A rule for one journal row, placed first so it wins.
    Q_INVOKABLE QString addRuleForTarget(const QString& target, const QString& action);
    Q_INVOKABLE QVariantMap importJson(const QString& text);
    Q_INVOKABLE QString exportJson() const;
    Q_INVOKABLE QString validateMatchers(const QString& matchers) const;

    Q_INVOKABLE void setJournalEnabled(bool enabled);
    // Poll the service while the journal page is visible.
    Q_INVOKABLE void setJournalActive(bool active);
    Q_INVOKABLE void clearJournal();
    Q_INVOKABLE void refreshJournal();

signals:
    void changed();
    void journalChanged();

private:
    QString commit(agent::RoutingRulesDocument document, QString preset, std::optional<bool> enabled);
    // "" when admitted, "disconnect" when a running engine must restart first.
    [[nodiscard]] QString publish();
    void load();
    void save();
    void pollJournal(std::optional<bool> setEnabled);
    [[nodiscard]] static std::optional<agent::RoutingRuleAction> actionFromString(const QString& action);
    [[nodiscard]] static QString actionToString(agent::RoutingRuleAction action);
    [[nodiscard]] static std::optional<agent::RoutingRule> parseRule(const QString& action, const QString& matchers,
        QString* error);

    QPointer<SplitTunnelController> split_;
    Publisher publisher_;
    std::optional<std::optional<agent::SplitTunnelPolicy>> published_;
    ClientFactory journalFactory_;
    ConnectedProbe connected_;
    std::unique_ptr<agent::ILocalAgentClient> journalClient_;
    std::unique_ptr<QSettings> settings_;
    agent::RoutingRulesDocument document_;
    QString preset_{QStringLiteral("all-vpn")};
    bool enabled_{false};
    QString error_;
    bool protocolSupported_{true};
    bool reconnectRequired_{false};
    bool journalEnabled_{false};
    bool journalActive_{false};
    bool journalBusy_{false};
    std::uint64_t journalSince_{0U};
    QVariantList journal_;
    QString journalError_;
    QTimer journalTimer_;
};

} // namespace devour::app
