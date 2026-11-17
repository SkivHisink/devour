#include "app/RoutingRulesController.h"

#include "app/ResponsiveTunnelAgent.h"
#include "app/SplitTunnelController.h"
#include "app/SplitTunnelSettings.h"

#include <QDateTime>
#include <QRegularExpression>

#include <algorithm>

// Android has no split-tunnel controller: rules are its only connection
// policy and go through the publisher alone.
#if defined(__ANDROID__)
#define DEVOUR_ROUTING_SPLIT_CONTROLLER 0
#else
#define DEVOUR_ROUTING_SPLIT_CONTROLLER 1
#endif

namespace devour::app {
namespace {

constexpr int JournalPollMilliseconds = 2000;
constexpr qsizetype MaximumJournalRows = 1000;

QString targetMatcherText(const QString& target)
{
    // A journal target is a name, "1.2.3.4:443" or "[2001:db8::1]:443".
    QString value = target.trimmed();
    if (value.startsWith(QLatin1Char('['))) {
        const auto close = value.indexOf(QLatin1Char(']'));
        return close > 1 ? value.mid(1, close - 1) : QString{};
    }
    if (value.count(QLatin1Char(':')) == 1) value = value.section(QLatin1Char(':'), 0, 0);
    return value;
}

} // namespace

RoutingRulesController::RoutingRulesController(SplitTunnelController* split, ClientFactory journalClient,
    ConnectedProbe connected, QObject* parent)
    : QObject(parent), split_(split), journalFactory_(std::move(journalClient)), connected_(std::move(connected)),
      settings_(std::make_unique<QSettings>())
{
    load();
    journalTimer_.setInterval(JournalPollMilliseconds);
    connect(&journalTimer_, &QTimer::timeout, this, [this] { pollJournal(std::nullopt); });
#if DEVOUR_ROUTING_SPLIT_CONTROLLER
    if (split_) {
        split_->setRoutingRulesSource([this] { return policy(); });
        if (enabled_) error_ = publish();
    }
#endif
}

RoutingRulesController::RoutingRulesController(std::shared_ptr<SplitTunnelSettings> sink, ClientFactory journalClient,
    ConnectedProbe connected, QObject* parent)
    : RoutingRulesController(sink ? Publisher([sink](const std::optional<agent::SplitTunnelPolicy>& policy) {
          sink->set(policy.value_or(agent::SplitTunnelPolicy{}));
          return true;
      }) : Publisher{}, std::move(journalClient), std::move(connected), parent)
{
}

RoutingRulesController::RoutingRulesController(Publisher publisher, ClientFactory journalClient,
    ConnectedProbe connected, QObject* parent)
    : QObject(parent), publisher_(std::move(publisher)), journalFactory_(std::move(journalClient)),
      connected_(std::move(connected)), settings_(std::make_unique<QSettings>())
{
    load();
    journalTimer_.setInterval(JournalPollMilliseconds);
    connect(&journalTimer_, &QTimer::timeout, this, [this] { pollJournal(std::nullopt); });
    // Only the next Connect reads the published rules, so binding them at
    // start is safe even beside an adopted running session.
    if (publisher_) error_ = publish();
    if (error_ == QStringLiteral("disconnect")) error_.clear();
}

RoutingRulesController::~RoutingRulesController()
{
#if DEVOUR_ROUTING_SPLIT_CONTROLLER
    if (split_) split_->setRoutingRulesSource({});
#endif
}

std::optional<agent::SplitTunnelPolicy> RoutingRulesController::policy() const
{
    if (!enabled_) return std::nullopt;
    return agent::routingRulesPolicy(document_);
}

QString RoutingRulesController::finalAction() const
{
    return actionToString(document_.final);
}

QVariantList RoutingRulesController::rules() const
{
    QVariantList result;
    for (const auto& rule : document_.rules) {
        QStringList matchers;
        for (const auto& value : rule.domains) matchers.push_back(QString::fromStdString(value));
        for (const auto& value : rule.ips) matchers.push_back(QString::fromStdString(value));
        result.push_back(QVariantMap{
            {QStringLiteral("action"), actionToString(rule.action)},
            {QStringLiteral("matchers"), matchers},
            {QStringLiteral("text"), matchers.join(QStringLiteral(", "))},
        });
    }
    return result;
}

void RoutingRulesController::setProtocol(const QString& protocol)
{
    const bool supported = protocol.isEmpty() || agent::routingRulesProtocolSupported(protocol.toStdString());
    if (supported == protocolSupported_) return;
    protocolSupported_ = supported;
    emit changed();
}

void RoutingRulesController::connectionChanged()
{
    if ((!split_ && !publisher_) || (connected_ && connected_())) return;
    // Rules saved while connected wait for a new engine configuration; once
    // the VPN is off they can be admitted for the next Connect.
    if (reconnectRequired_ || !error_.isEmpty()) {
        error_ = publish();
        reconnectRequired_ = error_ == QStringLiteral("disconnect");
        emit changed();
    }
}

std::optional<agent::RoutingRuleAction> RoutingRulesController::actionFromString(const QString& action)
{
    if (action == QStringLiteral("direct")) return agent::RoutingRuleAction::Direct;
    if (action == QStringLiteral("proxy")) return agent::RoutingRuleAction::Proxy;
    if (action == QStringLiteral("block")) return agent::RoutingRuleAction::Block;
    return std::nullopt;
}

QString RoutingRulesController::actionToString(const agent::RoutingRuleAction action)
{
    switch (action) {
    case agent::RoutingRuleAction::Direct: return QStringLiteral("direct");
    case agent::RoutingRuleAction::Block: return QStringLiteral("block");
    case agent::RoutingRuleAction::Proxy: break;
    }
    return QStringLiteral("proxy");
}

std::optional<agent::RoutingRule> RoutingRulesController::parseRule(const QString& action, const QString& matchers,
    QString* error)
{
    const auto parsedAction = actionFromString(action);
    if (!parsedAction) {
        if (error) *error = QStringLiteral("action");
        return std::nullopt;
    }
    agent::RoutingRule rule{.action = *parsedAction};
    static const QRegularExpression separators(QStringLiteral("[,;\\s]+"));
    for (const auto& token : matchers.split(separators, Qt::SkipEmptyParts)) {
        const auto normalized = agent::normalizeRoutingMatcher(token.toStdString());
        if (!normalized) {
            if (error) *error = QStringLiteral("invalid:") + token;
            return std::nullopt;
        }
        auto& list = normalized->ip ? rule.ips : rule.domains;
        if (std::ranges::find(list, normalized->matcher) == list.end()) list.push_back(normalized->matcher);
    }
    if (rule.domains.empty() && rule.ips.empty()) {
        if (error) *error = QStringLiteral("empty");
        return std::nullopt;
    }
    if (rule.domains.size() + rule.ips.size() > agent::MaximumRoutingRuleMatchers) {
        if (error) *error = QStringLiteral("limits");
        return std::nullopt;
    }
    return rule;
}

QString RoutingRulesController::commit(agent::RoutingRulesDocument document, QString preset,
    const std::optional<bool> enabled)
{
    if (!agent::isValidSplitTunnelPolicy(agent::routingRulesPolicy(document))) return QStringLiteral("limits");
    const bool nextEnabled = enabled.value_or(enabled_);
#if DEVOUR_ROUTING_SPLIT_CONTROLLER
    if (nextEnabled && split_ && split_->legacyModesEnabled()) {
        // One mode at a time: the rules replace exclusions/inverse/apps.
        for (const auto& refusal : {split_->requestExclusionsEnabled(false), split_->requestInverseEnabled(false),
                 split_->requestApplicationsEnabled(false)}) {
            if (!refusal.isEmpty()) {
                error_ = refusal;
                emit changed();
                return refusal;
            }
        }
    }
#endif
    document_ = std::move(document);
    preset_ = std::move(preset);
    enabled_ = nextEnabled;
    save();
    error_ = publish();
    reconnectRequired_ = error_ == QStringLiteral("disconnect");
    if (reconnectRequired_) error_.clear();
    emit changed();
    return error_;
}

QString RoutingRulesController::publish()
{
#if DEVOUR_ROUTING_SPLIT_CONTROLLER
    if (split_) return split_->publishRoutingRules();
#endif
    if (!publisher_) return {};
    auto next = policy();
    if (published_ && *published_ == next) return {};
    // Bound now so an automatic reconnect already uses it. The engine renders
    // rules at start: a running tunnel keeps the old ones until reconnected.
    if (!publisher_(next)) return QStringLiteral("storage");
    published_ = std::move(next);
    return connected_ && connected_() ? QStringLiteral("disconnect") : QString{};
}

QString RoutingRulesController::setEnabled(const bool enabled)
{
    if (enabled == enabled_ && error_.isEmpty()) return {};
    return commit(document_, preset_, enabled);
}

QString RoutingRulesController::applyPreset(const QString& id)
{
    const auto preset = agent::routingRulesPreset(id.toStdString());
    if (!preset) return QStringLiteral("preset");
    return commit(*preset, id, std::nullopt);
}

QString RoutingRulesController::setFinalAction(const QString& action)
{
    const auto parsed = actionFromString(action);
    if (!parsed || *parsed == agent::RoutingRuleAction::Block) return QStringLiteral("action");
    auto document = document_;
    document.final = *parsed;
    return commit(std::move(document), QStringLiteral("custom"), std::nullopt);
}

QString RoutingRulesController::addRule(const QString& action, const QString& matchers)
{
    QString error;
    auto rule = parseRule(action, matchers, &error);
    if (!rule) return error;
    auto document = document_;
    if (document.rules.size() >= agent::MaximumRoutingRules) return QStringLiteral("limits");
    document.rules.push_back(std::move(*rule));
    return commit(std::move(document), QStringLiteral("custom"), std::nullopt);
}

QString RoutingRulesController::updateRule(const int index, const QString& action, const QString& matchers)
{
    if (index < 0 || static_cast<std::size_t>(index) >= document_.rules.size()) return QStringLiteral("index");
    QString error;
    auto rule = parseRule(action, matchers, &error);
    if (!rule) return error;
    auto document = document_;
    document.rules[static_cast<std::size_t>(index)] = std::move(*rule);
    return commit(std::move(document), QStringLiteral("custom"), std::nullopt);
}

QString RoutingRulesController::removeRule(const int index)
{
    if (index < 0 || static_cast<std::size_t>(index) >= document_.rules.size()) return QStringLiteral("index");
    auto document = document_;
    document.rules.erase(document.rules.begin() + index);
    return commit(std::move(document), QStringLiteral("custom"), std::nullopt);
}

QString RoutingRulesController::moveRule(const int from, const int to)
{
    const auto size = static_cast<int>(document_.rules.size());
    if (from < 0 || from >= size || to < 0 || to >= size) return QStringLiteral("index");
    if (from == to) return {};
    auto document = document_;
    auto rule = std::move(document.rules[static_cast<std::size_t>(from)]);
    document.rules.erase(document.rules.begin() + from);
    document.rules.insert(document.rules.begin() + to, std::move(rule));
    return commit(std::move(document), QStringLiteral("custom"), std::nullopt);
}

QString RoutingRulesController::addRuleForTarget(const QString& target, const QString& action)
{
    QString error;
    auto rule = parseRule(action, targetMatcherText(target), &error);
    if (!rule) return error;
    auto document = document_;
    if (document.rules.size() >= agent::MaximumRoutingRules) return QStringLiteral("limits");
    document.rules.insert(document.rules.begin(), std::move(*rule));
    return commit(std::move(document), QStringLiteral("custom"), std::nullopt);
}

QVariantMap RoutingRulesController::importJson(const QString& text)
{
    const auto imported = agent::importRoutingRulesJson(text.toStdString());
    QVariantMap result{
        {QStringLiteral("error"), QString::fromStdString(imported.error)},
        {QStringLiteral("skippedRules"), static_cast<int>(imported.skippedRules)},
        {QStringLiteral("skippedValues"), static_cast<int>(imported.skippedValues)},
        {QStringLiteral("count"), imported.document ? static_cast<int>(imported.document->rules.size()) : 0},
    };
    if (imported.document) {
        const auto error = commit(*imported.document, QStringLiteral("custom"), std::nullopt);
        if (!error.isEmpty()) result[QStringLiteral("error")] = error;
    }
    return result;
}

QString RoutingRulesController::exportJson() const
{
    return QString::fromStdString(agent::exportRoutingRulesJson(document_));
}

QString RoutingRulesController::validateMatchers(const QString& matchers) const
{
    QString error;
    return parseRule(QStringLiteral("proxy"), matchers, &error) ? QString{} : error;
}

void RoutingRulesController::load()
{
    settings_->beginGroup(QStringLiteral("RoutingRules"));
    enabled_ = settings_->value(QStringLiteral("enabled"), false).toBool();
    preset_ = settings_->value(QStringLiteral("preset"), QStringLiteral("all-vpn")).toString();
    const auto stored = settings_->value(QStringLiteral("document")).toString();
    settings_->endGroup();
    // No rules until the user writes some: everything goes via the VPN.
    document_ = *agent::routingRulesPreset("all-vpn");
    if (!stored.isEmpty()) {
        if (const auto imported = agent::importRoutingRulesJson(stored.toStdString()); imported.document)
            document_ = *imported.document;
    }
    // The app is not tied to one country. Older builds started from the
    // Russia-specific sets; a set still exactly as shipped is dropped, while
    // rules the user edited stay theirs.
    if (preset_ == QStringLiteral("russia-direct") || preset_ == QStringLiteral("blocked-only")) {
        const auto shipped = agent::routingRulesPreset(preset_.toStdString());
        if (stored.isEmpty() || (shipped && document_ == *shipped)) document_ = *agent::routingRulesPreset("all-vpn");
        preset_ = document_.rules.empty() ? QStringLiteral("all-vpn") : QStringLiteral("custom");
        save();
    }
}

void RoutingRulesController::save()
{
    settings_->beginGroup(QStringLiteral("RoutingRules"));
    settings_->setValue(QStringLiteral("enabled"), enabled_);
    settings_->setValue(QStringLiteral("preset"), preset_);
    // An empty rule list (the "all VPN" default) has no exportable rules.
    if (document_.rules.empty()) settings_->remove(QStringLiteral("document"));
    else settings_->setValue(QStringLiteral("document"), exportJson());
    settings_->endGroup();
    settings_->sync();
}

void RoutingRulesController::setJournalEnabled(const bool enabled)
{
    if (!journalFactory_) return;
    journalEnabled_ = enabled;
    if (!enabled) {
        journal_.clear();
        journalSince_ = 0U;
    }
    emit journalChanged();
    pollJournal(enabled);
}

void RoutingRulesController::setJournalActive(const bool active)
{
    journalActive_ = active;
    if (active && journalFactory_) {
        journalTimer_.start();
        pollJournal(std::nullopt);
    } else {
        journalTimer_.stop();
    }
}

void RoutingRulesController::clearJournal()
{
    journal_.clear();
    emit journalChanged();
}

void RoutingRulesController::refreshJournal()
{
    pollJournal(std::nullopt);
}

void RoutingRulesController::pollJournal(std::optional<bool> setEnabled)
{
    if (!journalFactory_ || journalBusy_ || (!setEnabled && !journalEnabled_)) return;
    // Every poll restates the switch: a restarted service starts with the
    // journal off, and a first request may not have reached it at all.
    if (!setEnabled) setEnabled = journalEnabled_;
    journalBusy_ = true;
    if (!journalClient_) journalClient_ = journalFactory_();
    std::optional<agent::TrafficJournalSnapshot> snapshot;
    if (journalClient_) {
        const agent::TrafficJournalQuery query{.since = journalSince_, .setEnabled = setEnabled};
        auto* client = journalClient_.get();
        try {
            snapshot = runAgentCancellation([client, query] { return client->trafficJournal(query); });
        } catch (...) {
            snapshot.reset();
        }
    }
    journalBusy_ = false;
    if (!snapshot) {
        // Not connected yet, or an older service: the switch is kept and is
        // sent again on the next poll.
        journalError_ = QStringLiteral("unavailable");
        emit journalChanged();
        return;
    }
    journalError_.clear();
    // A restarted service numbers its entries from the beginning again.
    if (snapshot->nextSequence <= journalSince_) journalSince_ = 0U;
    QVariantList fresh;
    for (const auto& entry : snapshot->entries) {
        journalSince_ = (std::max)(journalSince_, entry.sequence);
        const auto domain = QString::fromStdString(entry.domain);
        const auto destination = QString::fromStdString(entry.destination);
        fresh.push_front(QVariantMap{
            {QStringLiteral("time"), QDateTime::fromMSecsSinceEpoch(entry.unixMilliseconds).toString(QStringLiteral("HH:mm:ss"))},
            {QStringLiteral("network"), QString::fromStdString(entry.network).toUpper()},
            {QStringLiteral("destination"), destination},
            {QStringLiteral("domain"), domain},
            {QStringLiteral("target"), domain.isEmpty() ? destination : domain},
            {QStringLiteral("rule"), QString::fromStdString(entry.rule)},
            {QStringLiteral("outbound"), QString::fromStdString(entry.outbound)},
        });
    }
    if (!fresh.isEmpty()) {
        fresh.append(journal_);
        if (fresh.size() > MaximumJournalRows) fresh.resize(MaximumJournalRows);
        journal_ = std::move(fresh);
    }
    emit journalChanged();
}

} // namespace devour::app
