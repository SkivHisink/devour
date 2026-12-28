#include "app/RoutingRulesController.h"

#include "app/ResponsiveTunnelAgent.h"
#include "app/SplitTunnelController.h"
#include "app/SplitTunnelSettings.h"
#include "agent/ProtocolDescriptor.h"

#include <QDateTime>
#include <QFile>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSaveFile>

#include <algorithm>
#include <unordered_set>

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
// With the journal page closed. Each read also keeps the service recording, so
// several may be missed before it stops.
constexpr int JournalBackgroundPollMilliseconds = 15'000;
static_assert(3 * JournalBackgroundPollMilliseconds < agent::TrafficJournalConsumerGrace.count());
constexpr int RulePublicationMilliseconds = 150;
constexpr int PublicationRetryMilliseconds = 2000;
constexpr int MaximumPublicationRetryMilliseconds = 30000;
constexpr qsizetype MaximumJournalRows = 1000;
constexpr qsizetype MaximumRuleNameLength = 64;

// A rule name is one line of text without control characters.
QString cleanRuleName(QString name)
{
    for (auto& character : name) {
        if (character.category() == QChar::Other_Control) character = QLatin1Char(' ');
    }
    return name.simplified();
}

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

// The rules array of any accepted import shape: a whole Xray config, its
// "routing" object or a bare "rules" array.
QJsonArray* rulesArrayOf(QJsonDocument& json, QJsonObject& root, QJsonObject& routing, QJsonArray& bare)
{
    if (json.isArray()) {
        bare = json.array();
        return &bare;
    }
    root = json.object();
    if (root.value(QStringLiteral("routing")).isObject()) {
        routing = root.value(QStringLiteral("routing")).toObject();
        bare = routing.value(QStringLiteral("rules")).toArray();
        return &bare;
    }
    bare = root.value(QStringLiteral("rules")).toArray();
    return &bare;
}

// Keep one enabled flag and name per surviving rule.
struct MarkedImport {
    agent::RoutingRulesImport imported;
    std::vector<bool> disabled;
    std::vector<QString> names;
};

MarkedImport importWithMarks(const QString& text)
{
    QJsonParseError parseError{};
    auto json = QJsonDocument::fromJson(text.toUtf8(), &parseError);
    if (parseError.error != QJsonParseError::NoError || json.isNull())
        return {agent::importRoutingRulesJson(text.toStdString()), {}, {}};
    QJsonObject root;
    QJsonObject routing;
    QJsonArray bare;
    auto* rules = rulesArrayOf(json, root, routing, bare);
    std::vector<bool> marks;
    std::vector<QString> names;
    bool anyOff = false;
    bool anyName = false;
    for (qsizetype index = 0; index < rules->size(); ++index) {
        auto entry = rules->at(index).toObject();
        const bool off = entry.contains(QStringLiteral("enabled")) && !entry.value(QStringLiteral("enabled")).toBool(true);
        anyOff = anyOff || off;
        marks.push_back(off);
        const auto tag = entry.value(QStringLiteral("ruleTag"));
        names.push_back(tag.isString() ? cleanRuleName(tag.toString()).left(MaximumRuleNameLength) : QString{});
        anyName = anyName || !names.back().isEmpty();
    }
    MarkedImport result;
    result.imported = agent::importRoutingRulesJson(text.toStdString(), true);
    if (!result.imported.document) return result;
    const auto count = result.imported.document->rules.size();
    if (!anyOff && !anyName) {
        result.disabled.assign(count, false);
        result.names.assign(count, QString{});
        return result;
    }
    if (result.imported.skippedRules == 0U && count == marks.size()) {
        result.disabled = std::move(marks);
        result.names = std::move(names);
        return result;
    }
    // Some rules were skipped: import one by one so each mark and name stays
    // with its rule.
    agent::RoutingRulesDocument document;
    document.final = result.imported.document->final;
    for (qsizetype index = 0; index < rules->size(); ++index) {
        const QJsonArray oneRule{rules->at(index)};
        QJsonDocument single(oneRule);
        if (root.value(QStringLiteral("routing")).isObject()) {
            routing.insert(QStringLiteral("rules"), oneRule);
            root.insert(QStringLiteral("routing"), routing);
            single = QJsonDocument(root);
        }
        const auto one = agent::importRoutingRulesJson(single.toJson(QJsonDocument::Compact).toStdString(), true);
        if (!one.document || one.document->rules.size() != 1U) continue;
        document.rules.push_back(one.document->rules.front());
        result.disabled.push_back(marks[static_cast<std::size_t>(index)]);
        result.names.push_back(names[static_cast<std::size_t>(index)]);
    }
    result.imported.document = std::move(document);
    return result;
}

// The network of an address matcher. Every engine takes ::ffff:a.b.c.d for the
// IPv4 address itself.
QPair<QHostAddress, int> matcherSubnet(const std::string& matcher)
{
    static const QHostAddress mapped(QStringLiteral("::ffff:0:0"));
    const auto subnet = QHostAddress::parseSubnet(QString::fromStdString(matcher));
    if (subnet.first.protocol() != QAbstractSocket::IPv6Protocol || subnet.second < 96 ||
        !subnet.first.isInSubnet(mapped, 96)) return subnet;
    return {QHostAddress(subnet.first.toIPv4Address()), subnet.second - 96};
}

bool mayMatchJournalTarget(const agent::RoutingRule& rule, const QString& host, const QHostAddress& destination)
{
    if (!host.isEmpty() && std::ranges::any_of(rule.domains, [&](const auto& matcher) {
            const auto text = QString::fromStdString(matcher);
            const auto colon = text.indexOf(QLatin1Char(':'));
            const auto kind = text.left(colon);
            const auto value = text.mid(colon + 1);
            if (kind == QStringLiteral("full")) return host == value;
            if (kind == QStringLiteral("domain")) return host == value || host.endsWith(QLatin1Char('.') + value);
            if (kind == QStringLiteral("keyword")) return host.contains(value);
            if (kind == QStringLiteral("regexp")) {
                const QRegularExpression pattern(value);
                return !pattern.isValid() || pattern.match(host).hasMatch();
            }
            return true;
        })) return true;
    return std::ranges::any_of(rule.ips, [&](const auto& matcher) {
        if (destination.isNull() || matcher.starts_with("geoip:")) return true;
        const auto subnet = matcherSubnet(matcher);
        if (subnet.first.isNull()) return true;
        if (!host.isEmpty()) {
            const int addressBits = subnet.first.protocol() == QAbstractSocket::IPv4Protocol ? 32 : 128;
            return subnet.second < addressBits || destination == subnet.first;
        }
        return destination.isInSubnet(subnet);
    });
}

// What a rule can match, sorted once so that comparing thousands of entries
// stays quick.
class RuleReach final {
public:
    explicit RuleReach(const agent::RoutingRule& rule) { add(rule); }

    void add(const agent::RoutingRule& rule)
    {
        for (const auto& matcher : rule.domains) {
            if (matcher.starts_with("full:")) hosts_.push_back(matcher.substr(5U));
            else if (matcher.starts_with("domain:")) sites_.push_back(matcher.substr(7U));
            else wide_ = true;
        }
        for (const auto& matcher : rule.ips) {
            const auto subnet = matcherSubnet(matcher);
            if (matcher.starts_with("geoip:") || subnet.first.isNull()) wide_ = true;
            else networks_.push_back(subnet);
        }
    }

    // One hostname, one site with its subdomains or one address: what a
    // journal row makes.
    [[nodiscard]] bool oneTarget() const
    {
        if (wide_ || hosts_.size() + sites_.size() + networks_.size() != 1U) return false;
        return networks_.empty() || networks_.front().second ==
            (networks_.front().first.protocol() == QAbstractSocket::IPv4Protocol ? 32 : 128);
    }

    // Whether one connection could match both this rule and a single target.
    [[nodiscard]] bool meets(const RuleReach& target) const
    {
        if (wide_) return true;
        const bool names = !hosts_.empty() || !sites_.empty();
        if (!target.networks_.empty()) {
            // A connection to that address may have any name.
            const auto& address = target.networks_.front().first;
            return names || std::ranges::any_of(networks_, [&address](const auto& subnet) { return address.isInSubnet(subnet); });
        }
        if (!networks_.empty()) return true;
        const auto within = [](const std::string& host, const std::string& site) {
            return host.ends_with(site) && (host.size() == site.size() || host[host.size() - site.size() - 1U] == '.');
        };
        if (!target.hosts_.empty()) {
            const auto& host = target.hosts_.front();
            return std::ranges::find(hosts_, host) != hosts_.end() ||
                std::ranges::any_of(sites_, [&](const auto& site) { return within(host, site); });
        }
        const auto& tree = target.sites_.front();
        return std::ranges::any_of(hosts_, [&](const auto& host) { return within(host, tree); }) ||
            std::ranges::any_of(sites_, [&](const auto& site) { return within(site, tree) || within(tree, site); });
    }

private:
    std::vector<std::string> hosts_;
    std::vector<std::string> sites_;
    std::vector<QPair<QHostAddress, int>> networks_;
    bool wide_{false};
};

} // namespace

RoutingRulesController::RoutingRulesController(SplitTunnelController* split, ClientFactory journalClient,
    ConnectedProbe connected, QObject* parent)
    : QObject(parent), split_(split), journalFactory_(std::move(journalClient)), connected_(std::move(connected)),
      settings_(std::make_unique<QSettings>())
{
    load();
    initializeJournalTimers();
    wasConnected_ = connected_ && connected_();
    publicationTimer_.setSingleShot(true);
    publicationTimer_.setInterval(RulePublicationMilliseconds);
    connect(&publicationTimer_, &QTimer::timeout, this, &RoutingRulesController::applyQueuedPublication);
    publicationRetryTimer_.setSingleShot(true);
    connect(&publicationRetryTimer_, &QTimer::timeout, this, &RoutingRulesController::retryPublication);
#if DEVOUR_ROUTING_SPLIT_CONTROLLER
    if (split_) {
        applicationCapture_ = split_->applicationsEnabled();
        connect(split, &SplitTunnelController::changed, this, [this] {
            if (const bool capture = split_->applicationsEnabled(); capture != applicationCapture_) {
                applicationCapture_ = capture;
                emit changed();
            }
        });
        if (enabled_) {
            split_->holdStoredRoutingRules();
            (void)requestPublication();
        } else {
            published_.emplace(std::nullopt);
        }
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
    initializeJournalTimers();
    wasConnected_ = connected_ && connected_();
    // Only the next Connect reads the published rules, so binding them at
    // start is safe even beside an adopted running session.
    if (publisher_) {
        (void)settlePublication();
        reconnectRequired_ = false;
        // The same goes for the names: an adopted session is taken to use them.
        if (namedRules_.empty() && error_.isEmpty()) startNaming(enabled_ ? activeRuleNames() : QStringList{});
    }
}

std::optional<agent::SplitTunnelPolicy> RoutingRulesController::policy() const
{
    if (!enabled_) return std::nullopt;
    return agent::routingRulesPolicy(effectiveDocument());
}

agent::RoutingRulesDocument RoutingRulesController::effectiveDocument() const
{
    agent::RoutingRulesDocument effective;
    effective.final = document_.final;
    for (std::size_t index = 0; index < document_.rules.size(); ++index) {
        if (index < disabled_.size() && disabled_[index]) continue;
        effective.rules.push_back(document_.rules[index]);
    }
    return effective;
}

QString RoutingRulesController::finalAction() const
{
    return actionToString(document_.final);
}

QVariantList RoutingRulesController::rules() const
{
    // Kinds drive the page's type filter: what the rule matches on.
    const auto domainKind = [](const std::string& value) {
        if (value.starts_with("geosite:")) return QStringLiteral("list");
        if (value.starts_with("keyword:") || value.starts_with("regexp:")) return QStringLiteral("pattern");
        return QStringLiteral("site");
    };
    QVariantList result;
    for (std::size_t index = 0; index < document_.rules.size(); ++index) {
        const auto& rule = document_.rules[index];
        QStringList matchers;
        QStringList kinds;
        bool hasRegexp = false;
        for (const auto& value : rule.domains) {
            if (value.starts_with("regexp:")) hasRegexp = true;
            matchers.push_back(QString::fromStdString(value));
            if (const auto kind = domainKind(value); !kinds.contains(kind)) kinds.push_back(kind);
        }
        for (const auto& value : rule.ips) {
            matchers.push_back(QString::fromStdString(value));
            const auto kind = value.starts_with("geoip:") ? QStringLiteral("country") : QStringLiteral("address");
            if (!kinds.contains(kind)) kinds.push_back(kind);
        }
        result.push_back(QVariantMap{
            {QStringLiteral("action"), actionToString(rule.action)},
            {QStringLiteral("matchers"), matchers},
            {QStringLiteral("text"), matchers.join(hasRegexp ? QStringLiteral("\n") : QStringLiteral(", "))},
            {QStringLiteral("kinds"), kinds},
            {QStringLiteral("network"), networkToString(rule.network)},
            {QStringLiteral("enabled"), !(index < disabled_.size() && disabled_[index])},
            {QStringLiteral("name"), index < names_.size() ? names_[index] : QString{}},
            {QStringLiteral("count"), static_cast<int>(matchers.size())},
        });
    }
    return result;
}

QStringList RoutingRulesController::activeRuleNames() const
{
    QStringList names;
    for (std::size_t index = 0; index < document_.rules.size(); ++index) {
        if (index < disabled_.size() && disabled_[index]) continue;
        names.push_back(index < names_.size() ? names_[index] : QString{});
    }
    return names;
}

void RoutingRulesController::startNaming(QStringList names)
{
    const auto now = QDateTime::currentMSecsSinceEpoch();
    std::erase_if(namedRules_, [now](const NamedRules& used) {
        return used.to && *used.to < now - agent::TrafficJournalRetentionMilliseconds;
    });
    if (!namedRules_.empty() && !namedRules_.back().to) {
        if (namedRules_.back().names == names) return;
        namedRules_.back().to = now;
    }
    namedRules_.push_back({now, std::nullopt, std::move(names)});
}

std::optional<QStringList> RoutingRulesController::stopNaming()
{
    if (namedRules_.empty() || namedRules_.back().to) return std::nullopt;
    namedRules_.back().to = QDateTime::currentMSecsSinceEpoch();
    return namedRules_.back().names;
}

QString RoutingRulesController::journalRuleName(const std::string& rule, const qint64 time) const
{
    // The engine numbers the rules that are on, from 1.
    if (!rule.starts_with('u')) return {};
    bool numbered = false;
    const auto number = QString::fromStdString(rule.substr(1U)).toInt(&numbered);
    if (!numbered) return {};
    const auto used = std::ranges::find_if(namedRules_, [time](const NamedRules& rules) {
        return time >= rules.from && (!rules.to || time < *rules.to);
    });
    return used == namedRules_.end() ? QString{} : used->names.value(number - 1);
}

void RoutingRulesController::setProtocol(const QString& protocol)
{
    const std::string code = protocol.toStdString();
    const auto* descriptor = agent::findProtocolDescriptor(code);
    bool native = false;
#ifdef _WIN32
    if (!descriptor) {
        const auto descriptors = agent::protocolDescriptors();
        const auto alias = std::ranges::find(descriptors, std::string_view(code),
            &agent::ProtocolDescriptor::publicCatalogCode);
        if (alias != descriptors.end()) descriptor = &*alias;
    }
    if (descriptor) {
        native = descriptor->engine == agent::ProtocolEngineKind::WireGuard ||
            descriptor->engine == agent::ProtocolEngineKind::AmneziaWireGuard;
    }
#endif
    const bool supported = code.empty() || (descriptor && agent::routingRulesProtocolSupported(descriptor->code));
    if (supported == protocolSupported_ && native == nativeTunnel_) return;
    protocolSupported_ = supported;
    nativeTunnel_ = native;
    emit changed();
}

void RoutingRulesController::connectionChanged()
{
    const bool connected = connected_ && connected_();
    const bool disconnected = wasConnected_ && !connected;
    wasConnected_ = connected;
    // A Windows rule apply is retried for the next Connect after a real
    // disconnect. Other publishers keep their disconnected retry behavior.
    if ((split_ ? disconnected : !connected) && (split_ || publisher_) && !applyPending() &&
        (reconnectRequired_ || !error_.isEmpty())) {
        (void)requestPublication();
        emit changed();
    }
}

bool RoutingRulesController::liveSession() const
{
    // A requested connection already counts as connected here. Until the
    // service has answered for the rules no Connect can start with them, so
    // they are not a live change: the service itself knows what it is running.
    return !publicationUnanswered_ && connected_ && connected_();
}

void RoutingRulesController::retryPublication()
{
    if (applyPending() || !publicationUnanswered_) return;
    (void)requestPublication();
    // Connect binds what is published: an edit made while the service was
    // answering has to be part of it, and so does one made during that answer.
    for (int round = 0; publicationQueued_ && round < 3; ++round) {
        publicationTimer_.stop();
        applyQueuedPublication();
    }
    emit changed();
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

std::optional<agent::RoutingRuleNetwork> RoutingRulesController::networkFromString(const QString& network)
{
    if (network.isEmpty() || network == QStringLiteral("any")) return agent::RoutingRuleNetwork::Any;
    if (network == QStringLiteral("tcp")) return agent::RoutingRuleNetwork::Tcp;
    if (network == QStringLiteral("udp")) return agent::RoutingRuleNetwork::Udp;
    return std::nullopt;
}

QString RoutingRulesController::networkToString(const agent::RoutingRuleNetwork network)
{
    switch (network) {
    case agent::RoutingRuleNetwork::Tcp: return QStringLiteral("tcp");
    case agent::RoutingRuleNetwork::Udp: return QStringLiteral("udp");
    case agent::RoutingRuleNetwork::Any: break;
    }
    return QStringLiteral("any");
}

std::optional<agent::RoutingRule> RoutingRulesController::parseRule(const QString& action, const QString& matchers,
    QString* error, const QString& network)
{
    const auto parsedAction = actionFromString(action);
    const auto parsedNetwork = networkFromString(network);
    if (!parsedAction || !parsedNetwork) {
        if (error) *error = QStringLiteral("action");
        return std::nullopt;
    }
    agent::RoutingRule rule{.action = *parsedAction, .network = *parsedNetwork};
    // A regexp occupies the rest of its line. Commas, spaces and semicolons
    // are part of the expression, including the comma in a repeat like {1,3}.
    static const QRegularExpression matcher(QStringLiteral(R"((?i:regexp:)[^\r\n]*|[^,;\s]+)"));
    auto tokens = matcher.globalMatch(matchers);
    qsizetype lastEnd = 0;
    // A rule holds thousands of entries: find repeats without rescanning it.
    std::unordered_set<std::string> seenDomains;
    std::unordered_set<std::string> seenIps;
    while (tokens.hasNext()) {
        const auto match = tokens.next();
        const auto token = match.captured();
        lastEnd = match.capturedEnd();
        auto normalized = agent::normalizeRoutingMatcher(token.toStdString());
        if (!normalized) {
            if (error) *error = QStringLiteral("invalid:") + token;
            return std::nullopt;
        }
        auto& list = normalized->ip ? rule.ips : rule.domains;
        if ((normalized->ip ? seenIps : seenDomains).insert(normalized->matcher).second)
            list.push_back(std::move(normalized->matcher));
        if (rule.domains.size() + rule.ips.size() > agent::MaximumRoutingRuleMatchers) {
            if (error) *error = QStringLiteral("limits");
            return std::nullopt;
        }
    }
    if (rule.domains.empty() && rule.ips.empty()) {
        if (error) *error = QStringLiteral("empty");
        return std::nullopt;
    }
    // Reject an incomplete list instead of saving only the prefix when an
    // editor or paste ends at a delimiter. A final line break is harmless.
    const auto tail = matchers.mid(lastEnd).trimmed();
    if (!tail.isEmpty()) {
        if (error) *error = QStringLiteral("invalid:") + tail;
        return std::nullopt;
    }
    return rule;
}

QString RoutingRulesController::commit(agent::RoutingRulesDocument document, QString preset,
    const std::optional<bool> enabled)
{
    // Same rules as now (toggle, final action): keep their on/off flags and
    // names. A different rule set (preset) starts with every rule on, unnamed.
    const bool same = document.rules == document_.rules;
    auto disabled = same ? disabled_ : std::vector<bool>(document.rules.size(), false);
    auto names = same ? names_ : std::vector<QString>(document.rules.size());
    return commit(std::move(document), std::move(disabled), std::move(names), std::move(preset), enabled);
}

QString RoutingRulesController::commit(agent::RoutingRulesDocument document, std::vector<bool> disabled,
    std::vector<QString> names, QString preset, const std::optional<bool> enabled)
{
    disabled.resize(document.rules.size(), false);
    names.resize(document.rules.size());
    if (!agent::isValidSplitTunnelPolicy(agent::routingRulesPolicy(document))) return QStringLiteral("limits");
    const bool nextEnabled = enabled.value_or(enabled_);
#if DEVOUR_ROUTING_SPLIT_CONTROLLER
    if (nextEnabled && split_ && (split_->enabled() || split_->inverseEnabled()))
        return QStringLiteral("conflict");
#endif
    document_ = std::move(document);
    disabled_ = std::move(disabled);
    names_ = std::move(names);
    preset_ = std::move(preset);
    enabled_ = nextEnabled;
    save();
    const auto error = requestPublication();
    emit changed();
    return error;
}

QString RoutingRulesController::requestPublication()
{
#if DEVOUR_ROUTING_SPLIT_CONTROLLER
    if (split_ && !applyPending() && !publicationUncertain_ && published_ && *published_ == policy())
        return settlePublication();
    if (split_ && (applyPending() || split_->mutationPending() ||
        agentCallInFlight() || liveSession())) {
        publicationQueued_ = true;
        error_.clear();
        reconnectRequired_ = false;
        if (!publishing_) publicationTimer_.start();
        return {};
    }
#endif
    return settlePublication();
}

void RoutingRulesController::applyQueuedPublication()
{
#if DEVOUR_ROUTING_SPLIT_CONTROLLER
    if (split_ && (split_->mutationPending() || agentCallInFlight())) {
        publicationTimer_.start();
        return;
    }
#endif
    publicationQueued_ = false;
    (void)settlePublication();
    emit changed();
}

QString RoutingRulesController::settlePublication()
{
    const auto next = policy();
    const bool live = liveSession();
    auto names = enabled_ ? activeRuleNames() : QStringList{};
    const bool sent = publicationUncertain_ || !published_ || *published_ != next;
    // Until the service answers either set of rules may decide a connection.
    auto previous = sent ? stopNaming() : std::nullopt;
    publishing_ = true;
    const auto result = publish(next);
    publishing_ = false;
    if (result.isEmpty()) {
        // Without the split controller a running tunnel keeps the rules it
        // started with, or takes the new ones when it reconnects by itself.
        const bool certain = split_ || !(connected_ && connected_()) ||
            (!namedRules_.empty() && !namedRules_.back().to);
        if (certain) startNaming(std::move(names));
    } else if (split_ && previous && (result == QStringLiteral("disconnect") ||
                   result == QStringLiteral("routing_rules_apply_failed"))) {
        // The session goes on with the rules it had.
        startNaming(std::move(*previous));
    }
    if (publicationQueued_) {
        // An edit delivered during the responsive IPC wait owns the status.
        publicationTimer_.start();
        return {};
    }
    reconnectRequired_ = result == QStringLiteral("disconnect");
    error_ = reconnectRequired_ ? QString{} : result;
    // A refused rule set waits for an edit, and a live change keeps the outcome
    // it was shown with. Only a missing answer is worth repeating. Saved rules
    // that found no session to change are in the same place: nothing holds them.
    publicationUnanswered_ = split_ && (!live || !published_) &&
        (result == QStringLiteral("admission") || result == QStringLiteral("busy") ||
            (live && result == QStringLiteral("disconnect")));
    if (publicationUnanswered_) {
        publicationRetryDelay_ = std::clamp(publicationRetryDelay_ * 2,
            PublicationRetryMilliseconds, MaximumPublicationRetryMilliseconds);
        publicationRetryTimer_.start(publicationRetryDelay_);
    } else {
        publicationRetryTimer_.stop();
        publicationRetryDelay_ = 0;
    }
    return error_;
}

QString RoutingRulesController::publish(const std::optional<agent::SplitTunnelPolicy>& next)
{
    if (!publicationUncertain_ && published_ && *published_ == next) {
        // A name alone changes nothing for a tunnel that still runs other rules.
        return publisher_ && reconnectRequired_ && connected_ && connected_() ? QStringLiteral("disconnect") : QString{};
    }
#if DEVOUR_ROUTING_SPLIT_CONTROLLER
    if (split_) {
        const bool connected = liveSession();
        try {
            if ((connected || split_->applicationsEnabled()) && !liveClient_ && journalFactory_)
                liveClient_ = journalFactory_();
        } catch (...) { }
        const auto error = split_->publishRoutingRules(next, connected, liveClient_.get());
        publicationUncertain_ = !error.isEmpty() && error != QStringLiteral("disconnect");
        if (error.isEmpty()) {
            published_ = next;
            ++appliedRevision_;
        }
        return error;
    }
#endif
    if (!publisher_) return {};
    // Bound now so an automatic reconnect already uses it. The engine renders
    // rules at start: a running tunnel keeps the old ones until reconnected.
    if (!publisher_(next)) return QStringLiteral("storage");
    published_ = next;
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

QString RoutingRulesController::addRule(const QString& action, const QString& matchers, const QString& network,
    const QString& name)
{
    const auto cleanName = cleanRuleName(name);
    if (cleanName.size() > MaximumRuleNameLength) return QStringLiteral("name");
    QString error;
    auto rule = parseRule(action, matchers, &error, network);
    if (!rule) return error;
    auto document = document_;
    if (document.rules.size() >= agent::MaximumRoutingRules) return QStringLiteral("limits");
    document.rules.push_back(std::move(*rule));
    auto disabled = disabled_;
    disabled.resize(document_.rules.size(), false);
    disabled.push_back(false);
    auto names = names_;
    names.resize(document_.rules.size());
    names.push_back(cleanName);
    return commit(std::move(document), std::move(disabled), std::move(names), QStringLiteral("custom"), std::nullopt);
}

QString RoutingRulesController::updateRule(const int index, const QString& action, const QString& matchers,
    const QString& network)
{
    if (index < 0 || static_cast<std::size_t>(index) >= document_.rules.size()) return QStringLiteral("index");
    QString error;
    auto rule = parseRule(action, matchers, &error, network);
    if (!rule) return error;
    auto document = document_;
    document.rules[static_cast<std::size_t>(index)] = std::move(*rule);
    // Editing keeps the rule's on/off state and name.
    return commit(std::move(document), disabled_, names_, QStringLiteral("custom"), std::nullopt);
}

QString RoutingRulesController::renameRule(const int index, const QString& name)
{
    if (index < 0 || static_cast<std::size_t>(index) >= document_.rules.size()) return QStringLiteral("index");
    const auto cleanName = cleanRuleName(name);
    if (cleanName.size() > MaximumRuleNameLength) return QStringLiteral("name");
    auto names = names_;
    names.resize(document_.rules.size());
    if (names[static_cast<std::size_t>(index)] == cleanName) return {};
    names[static_cast<std::size_t>(index)] = cleanName;
    return commit(document_, disabled_, std::move(names), QStringLiteral("custom"), std::nullopt);
}

QString RoutingRulesController::removeRule(const int index)
{
    if (index < 0 || static_cast<std::size_t>(index) >= document_.rules.size()) return QStringLiteral("index");
    auto document = document_;
    document.rules.erase(document.rules.begin() + index);
    auto disabled = disabled_;
    disabled.resize(document_.rules.size(), false);
    disabled.erase(disabled.begin() + index);
    auto names = names_;
    names.resize(document_.rules.size());
    names.erase(names.begin() + index);
    return commit(std::move(document), std::move(disabled), std::move(names), QStringLiteral("custom"), std::nullopt);
}

QString RoutingRulesController::removeMatcher(const int index, const QString& matcher)
{
    if (index < 0 || static_cast<std::size_t>(index) >= document_.rules.size()) return QStringLiteral("index");
    auto document = document_;
    auto& rule = document.rules[static_cast<std::size_t>(index)];
    const auto value = matcher.toStdString();
    const auto erase = [&value](std::vector<std::string>& list) { return std::erase(list, value) != 0U; };
    if (!erase(rule.domains) && !erase(rule.ips)) return QStringLiteral("index");
    if (rule.domains.empty() && rule.ips.empty()) return QStringLiteral("empty");
    return commit(std::move(document), disabled_, names_, QStringLiteral("custom"), std::nullopt);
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
    auto disabled = disabled_;
    disabled.resize(document_.rules.size(), false);
    const bool flag = disabled[static_cast<std::size_t>(from)];
    disabled.erase(disabled.begin() + from);
    disabled.insert(disabled.begin() + to, flag);
    auto names = names_;
    names.resize(document_.rules.size());
    auto name = std::move(names[static_cast<std::size_t>(from)]);
    names.erase(names.begin() + from);
    names.insert(names.begin() + to, std::move(name));
    return commit(std::move(document), std::move(disabled), std::move(names), QStringLiteral("custom"), std::nullopt);
}

QString RoutingRulesController::setRuleEnabled(const int index, const bool enabled)
{
    if (index < 0 || static_cast<std::size_t>(index) >= document_.rules.size()) return QStringLiteral("index");
    auto disabled = disabled_;
    disabled.resize(document_.rules.size(), false);
    if (disabled[static_cast<std::size_t>(index)] == !enabled) return {};
    disabled[static_cast<std::size_t>(index)] = !enabled;
    return commit(document_, std::move(disabled), names_, QStringLiteral("custom"), std::nullopt);
}

QVariantMap RoutingRulesController::addTargetsToFolder(const QStringList& targets, const int folder,
    const QString& name, const QString& action)
{
    QVariantMap result{{QStringLiteral("error"), QString{}}, {QStringLiteral("added"), 0},
        {QStringLiteral("moved"), 0}, {QStringLiteral("folder"), folder}};
    const auto fail = [&result](const QString& error) {
        result[QStringLiteral("error")] = error;
        return result;
    };
    // What each journal row matches: its site or address, any port.
    std::vector<agent::RoutingMatcherInput> matchers;
    for (const auto& target : targets) {
        const auto text = targetMatcherText(target);
        auto normalized = agent::normalizeRoutingMatcher(text.toStdString());
        if (!normalized) return fail(QStringLiteral("invalid:") + text);
        if (std::ranges::none_of(matchers, [&normalized](const auto& known) {
                return known.ip == normalized->ip && known.matcher == normalized->matcher;
            }))
            matchers.push_back(std::move(*normalized));
    }
    if (matchers.empty()) return fail(QStringLiteral("empty"));

    auto document = document_;
    auto disabled = disabled_;
    disabled.resize(document.rules.size(), false);
    auto names = names_;
    names.resize(document.rules.size());
    std::size_t place = 0U;
    if (folder >= 0) {
        if (static_cast<std::size_t>(folder) >= document.rules.size()) return fail(QStringLiteral("index"));
        place = static_cast<std::size_t>(folder);
    } else {
        const auto parsedAction = actionFromString(action);
        if (!parsedAction) return fail(QStringLiteral("action"));
        const auto cleanName = cleanRuleName(name);
        if (cleanName.size() > MaximumRuleNameLength) return fail(QStringLiteral("name"));
        // A name already used for this action is the same folder. A full one
        // goes on in the next folder with that name.
        const auto fits = [&matchers](const agent::RoutingRule& rule) {
            const auto added = std::ranges::count_if(matchers, [&rule](const auto& matcher) {
                const auto& list = matcher.ip ? rule.ips : rule.domains;
                return std::ranges::find(list, matcher.matcher) == list.end();
            });
            return rule.domains.size() + rule.ips.size() + static_cast<std::size_t>(added) <=
                agent::MaximumRoutingRuleMatchers;
        };
        std::optional<std::size_t> existing;
        for (std::size_t index = 0; !cleanName.isEmpty() && index < document.rules.size() && !existing; ++index) {
            const auto& rule = document.rules[index];
            if (names[index] == cleanName && rule.action == *parsedAction &&
                rule.network == agent::RoutingRuleNetwork::Any && fits(rule))
                existing = index;
        }
        if (existing) {
            place = *existing;
        } else {
            if (document.rules.size() >= agent::MaximumRoutingRules) return fail(QStringLiteral("limits"));
            // First in the list, so a new folder wins like a single journal rule did.
            document.rules.insert(document.rules.begin(), agent::RoutingRule{.action = *parsedAction});
            disabled.insert(disabled.begin(), false);
            names.insert(names.begin(), cleanName);
        }
    }

    const auto& target = document.rules[place];
    const auto targetAction = target.action;
    const auto targetNetwork = target.network;
    // A turned-off folder decides nothing: filling it leaves the rules that
    // decide now as they are.
    const bool targetOn = !disabled[place];
    int added = 0;
    int moved = 0;
    for (const auto& matcher : matchers) {
        // The same entry in a turned-on rule with another action would keep
        // deciding if that rule comes first: the newest choice takes it over.
        for (std::size_t index = 0; targetOn && index < document.rules.size(); ++index) {
            auto& rule = document.rules[index];
            if (index == place || disabled[index] || rule.action == targetAction) continue;
            if (targetNetwork != agent::RoutingRuleNetwork::Any && rule.network != targetNetwork) continue;
            if (std::erase(matcher.ip ? rule.ips : rule.domains, matcher.matcher) != 0U) ++moved;
        }
        auto& list = matcher.ip ? document.rules[place].ips : document.rules[place].domains;
        if (std::ranges::find(list, matcher.matcher) != list.end()) continue;
        list.push_back(matcher.matcher);
        ++added;
    }
    const auto& placed = document.rules[place];
    if (placed.domains.size() + placed.ips.size() > agent::MaximumRoutingRuleMatchers) return fail(QStringLiteral("limits"));
    // A rule whose only entries moved has nothing left to match.
    for (std::size_t index = document.rules.size(); index-- > 0U;) {
        const auto& rule = document.rules[index];
        if (index == place || !rule.domains.empty() || !rule.ips.empty()) continue;
        document.rules.erase(document.rules.begin() + static_cast<std::ptrdiff_t>(index));
        disabled.erase(disabled.begin() + static_cast<std::ptrdiff_t>(index));
        names.erase(names.begin() + static_cast<std::ptrdiff_t>(index));
        if (index < place) --place;
    }
    result[QStringLiteral("added")] = added;
    result[QStringLiteral("moved")] = moved;
    result[QStringLiteral("folder")] = static_cast<int>(place);
    if (added == 0 && moved == 0) return result;
    const auto error = commit(std::move(document), std::move(disabled), std::move(names), QStringLiteral("custom"),
        std::nullopt);
    if (!error.isEmpty()) return fail(error);
    return result;
}

QVariantMap RoutingRulesController::applyJournalQuickAction(const QString& target, const QString& name,
    const QString& action, const QString& destination)
{
    QVariantMap result{{QStringLiteral("error"), QString{}}, {QStringLiteral("added"), 0},
        {QStringLiteral("moved"), 0}, {QStringLiteral("folder"), -1}};
    const auto fail = [&result](const QString& error) {
        result[QStringLiteral("error")] = error;
        return result;
    };
    const auto parsedAction = actionFromString(action);
    if (!parsedAction) return fail(QStringLiteral("action"));
    const auto cleanName = cleanRuleName(name);
    if (cleanName.size() > MaximumRuleNameLength) return fail(QStringLiteral("name"));

    const auto targetText = targetMatcherText(target);
    auto matcher = agent::normalizeRoutingMatcher(targetText.toStdString());
    if (!matcher || (matcher->ip ? matcher->matcher.starts_with("geoip:") || matcher->matcher.find('/') != std::string::npos
                               : !matcher->matcher.starts_with("domain:")))
        return fail(QStringLiteral("invalid:") + targetText);
    if (!matcher->ip) matcher->matcher.replace(0U, std::string_view("domain:").size(), "full:");

    auto document = document_;
    auto disabled = disabled_;
    disabled.resize(document.rules.size(), false);
    auto names = names_;
    names.resize(document.rules.size());
    const auto host = matcher->ip ? QString{} : QString::fromStdString(matcher->matcher.substr(5U));
    const QHostAddress observed(matcher->ip ? targetText : targetMatcherText(destination));
    const auto matches = [&matcher](auto& rule) -> auto& {
        return matcher->ip ? rule.ips : rule.domains;
    };
    int moved = 0;
    for (auto index = document.rules.size(); index > 0U;) {
        --index;
        auto& rule = document.rules[index];
        if (disabled[index] || rule.action == *parsedAction) continue;
        const auto removed = std::erase(matches(rule), matcher->matcher);
        moved += static_cast<int>(removed);
        if (removed && rule.domains.empty() && rule.ips.empty()) {
            document.rules.erase(document.rules.begin() + index);
            names.erase(names.begin() + index);
            disabled.erase(disabled.begin() + index);
        }
    }

    // The folder that has this target already, otherwise the first with room.
    auto place = document.rules.size();
    for (std::size_t index = 0; index < document.rules.size(); ++index) {
        if (disabled[index]) continue;
        const auto& rule = document.rules[index];
        if (rule.action != *parsedAction) {
            // A folder behind this rule might never decide for the target.
            if (mayMatchJournalTarget(rule, host, observed)) break;
            continue;
        }
        if (names[index] != cleanName || rule.network != agent::RoutingRuleNetwork::Any) continue;
        const auto& list = matches(rule);
        if (std::ranges::find(list, matcher->matcher) != list.end()) {
            place = index;
            break;
        }
        if (place == document.rules.size() &&
            rule.domains.size() + rule.ips.size() < agent::MaximumRoutingRuleMatchers) place = index;
    }
    if (place == document.rules.size()) {
        if (document.rules.size() >= agent::MaximumRoutingRules) return fail(QStringLiteral("limits"));
        document.rules.insert(document.rules.begin(), agent::RoutingRule{.action = *parsedAction});
        disabled.insert(disabled.begin(), false);
        names.insert(names.begin(), cleanName);
        place = 0U;
    }
    auto& list = matches(document.rules[place]);
    const bool added = std::ranges::find(list, matcher->matcher) == list.end();
    if (added) list.push_back(std::move(matcher->matcher));
    if (added || moved) {
        const auto error = commit(std::move(document), std::move(disabled), std::move(names),
            QStringLiteral("custom"), std::nullopt);
        if (!error.isEmpty()) return fail(error);
    }
    result[QStringLiteral("added")] = added ? 1 : 0;
    result[QStringLiteral("moved")] = moved;
    result[QStringLiteral("folder")] = static_cast<int>(place);
    return result;
}

QVariantMap RoutingRulesController::gatherSingleRules(const QVariantMap& folderNames, const bool apply)
{
    struct Item {
        agent::RoutingRule rule;
        RuleReach reach;
        QString name;
        bool off{false};
        bool single{false}; // still a lone journal rule
        bool folder{false}; // takes lone rules with its action
        bool fresh{false};  // a folder made here, not named yet
        bool grown{false};
    };
    QVariantMap result{{QStringLiteral("error"), QString{}}, {QStringLiteral("gathered"), 0},
        {QStringLiteral("folders"), 0}, {QStringLiteral("left"), 0}};
    const auto isSingle = [this](const std::size_t index) {
        const auto& rule = document_.rules[index];
        return (index >= disabled_.size() || !disabled_[index]) && (index >= names_.size() || names_[index].isEmpty()) &&
            rule.network == agent::RoutingRuleNetwork::Any && rule.domains.size() + rule.ips.size() == 1U &&
            RuleReach(rule).oneTarget();
    };
    const auto folderName = [&folderNames](const agent::RoutingRuleAction action) {
        return cleanRuleName(folderNames.value(actionToString(action)).toString());
    };
    std::vector<bool> singles(document_.rules.size());
    bool any = false;
    for (std::size_t index = 0U; index < singles.size(); ++index) {
        singles[index] = isSingle(index);
        any = any || singles[index];
    }
    if (!any) return result;

    std::vector<Item> items;
    items.reserve(document_.rules.size());
    for (std::size_t index = 0U; index < document_.rules.size(); ++index) {
        const auto& rule = document_.rules[index];
        Item item{.rule = rule, .reach = RuleReach(rule), .name = index < names_.size() ? names_[index] : QString{},
            .off = index < disabled_.size() && disabled_[index], .single = singles[index]};
        item.folder = !item.off && !item.name.isEmpty() && item.name == folderName(rule.action) &&
            rule.network == agent::RoutingRuleNetwork::Any;
        items.push_back(std::move(item));
    }

    // When an address is blocked for one transport only, the Windows tunnel
    // keeps a site at that address in the VPN if the site's rule stands before
    // the address's rule, and lets it go directly otherwise. The order of sites
    // and addresses that go directly must stay in such a list.
    const bool transportBlock = std::ranges::any_of(document_.rules, [](const auto& rule) {
        return rule.action == agent::RoutingRuleAction::Block && rule.network != agent::RoutingRuleNetwork::Any && !rule.ips.empty();
    });
    const auto apart = [transportBlock](const Item& one, const Item& other) {
        return transportBlock && one.rule.action == agent::RoutingRuleAction::Direct &&
            ((!one.rule.ips.empty() && !other.rule.domains.empty()) || (!one.rule.domains.empty() && !other.rule.ips.empty()));
    };
    // Rules are checked from the top and the first match decides. A lone rule
    // may therefore move past rules with its own action, and past others that
    // cannot match what it matches. A turned-off rule counts too: turning it on
    // later must mean the same as before.
    const auto passes = [&apart](const Item& moving, const Item& other) {
        return other.rule.action == moving.rule.action ? !apart(moving, other) : !other.reach.meets(moving.reach);
    };
    const auto takes = [&apart](const Item& folder, const Item& moving) {
        return folder.rule.action == moving.rule.action && !apart(moving, folder) &&
            folder.rule.domains.size() + folder.rule.ips.size() < agent::MaximumRoutingRuleMatchers;
    };
    int gathered = 0;
    const auto join = [&items, &gathered](const std::size_t place, const std::size_t from) {
        auto& folder = items[place];
        folder.grown = true;
        if (folder.single) {
            folder.single = false;
            folder.folder = folder.fresh = true;
            ++gathered;
        }
        const auto append = [](auto& list, const auto& entries) {
            for (const auto& entry : entries)
                if (std::ranges::find(list, entry) == list.end()) list.push_back(entry);
        };
        append(folder.rule.domains, items[from].rule.domains);
        append(folder.rule.ips, items[from].rule.ips);
        folder.reach.add(items[from].rule);
        items.erase(items.begin() + static_cast<std::ptrdiff_t>(from));
        ++gathered;
    };
    // The folders that are already there first, wherever they stand.
    for (std::size_t index = 0U; index < items.size();) {
        std::optional<std::size_t> place;
        if (items[index].single) {
            for (auto above = index; above-- > 0U && !place;) {
                if (items[above].folder && takes(items[above], items[index])) place = above;
                else if (!passes(items[index], items[above])) break;
            }
            for (auto below = index + 1U; below < items.size() && !place; ++below) {
                if (items[below].folder && takes(items[below], items[index])) place = below;
                else if (!passes(items[index], items[below])) break;
            }
        }
        if (place) join(*place, index);
        else ++index;
    }
    // Then the rest among themselves, at the topmost place each can reach.
    for (std::size_t index = 0U; index < items.size();) {
        std::optional<std::size_t> place;
        for (auto above = index; items[index].single && above-- > 0U;) {
            if ((items[above].folder || items[above].single) && takes(items[above], items[index])) place = above;
            else if (!passes(items[index], items[above])) break;
        }
        if (place) join(*place, index);
        else ++index;
    }

    int folders = 0;
    int left = 0;
    for (std::size_t index = 0U; index < items.size(); ++index) {
        auto& item = items[index];
        if (item.single) ++left;
        if (item.grown) ++folders;
        if (!item.fresh) continue;
        // One name for one folder: a second one gets a number.
        const auto name = folderName(item.rule.action);
        if (name.isEmpty() || name.size() > MaximumRuleNameLength - 5) {
            result[QStringLiteral("error")] = QStringLiteral("name");
            return result;
        }
        const auto used = [&items](const QString& candidate) {
            return std::ranges::any_of(items, [&candidate](const auto& other) { return other.name == candidate; });
        };
        auto candidate = name;
        for (int number = 2; used(candidate); ++number) candidate = name + QLatin1Char(' ') + QString::number(number);
        item.name = std::move(candidate);
    }
    result[QStringLiteral("gathered")] = gathered;
    result[QStringLiteral("folders")] = folders;
    result[QStringLiteral("left")] = left;
    if (!apply || gathered == 0) return result;

    agent::RoutingRulesDocument document;
    document.final = document_.final;
    std::vector<bool> disabled;
    std::vector<QString> names;
    for (auto& item : items) {
        document.rules.push_back(std::move(item.rule));
        disabled.push_back(item.off);
        names.push_back(std::move(item.name));
    }
    result[QStringLiteral("error")] = commit(std::move(document), std::move(disabled), std::move(names),
        QStringLiteral("custom"), std::nullopt);
    return result;
}

QVariantMap RoutingRulesController::importJson(const QString& text)
{
    auto marked = importWithMarks(text);
    const auto& imported = marked.imported;
    QVariantMap result{
        {QStringLiteral("error"), QString::fromStdString(imported.error)},
        {QStringLiteral("skippedRules"), static_cast<int>(imported.skippedRules)},
        {QStringLiteral("skippedValues"), static_cast<int>(imported.skippedValues)},
        {QStringLiteral("count"), imported.document ? static_cast<int>(imported.document->rules.size()) : 0},
    };
    if (imported.document) {
        const auto error = commit(*imported.document, std::move(marked.disabled), std::move(marked.names),
            QStringLiteral("custom"), std::nullopt);
        if (!error.isEmpty()) result[QStringLiteral("error")] = error;
    }
    return result;
}

QString RoutingRulesController::exportJson() const
{
    const auto plain = QString::fromStdString(agent::exportRoutingRulesJson(document_));
    if (std::ranges::none_of(disabled_, [](const bool off) { return off; }) &&
        std::ranges::all_of(names_, [](const QString& name) { return name.isEmpty(); }))
        return plain;
    // Name rules with Xray's own ruleTag and mark turned-off rules; Xray
    // itself ignores the extra key.
    auto json = QJsonDocument::fromJson(plain.toUtf8());
    auto root = json.object();
    auto routing = root.value(QStringLiteral("routing")).toObject();
    auto rules = routing.value(QStringLiteral("rules")).toArray();
    for (qsizetype index = 0; index < rules.size(); ++index) {
        const auto position = static_cast<std::size_t>(index);
        const bool off = position < disabled_.size() && disabled_[position];
        const bool named = position < names_.size() && !names_[position].isEmpty();
        if (!off && !named) continue;
        auto entry = rules.at(index).toObject();
        if (named) entry.insert(QStringLiteral("ruleTag"), names_[position]);
        if (off) entry.insert(QStringLiteral("enabled"), false);
        rules.replace(index, entry);
    }
    routing.insert(QStringLiteral("rules"), rules);
    root.insert(QStringLiteral("routing"), routing);
    return QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Indented));
}

QVariantMap RoutingRulesController::importFromFile(const QUrl& file)
{
    QFile source(file.isLocalFile() ? file.toLocalFile() : file.toString());
    // The codec's own document bound: a bounded read keeps a wrong pick harmless.
    constexpr auto MaximumBytes = static_cast<qint64>(agent::MaximumRoutingRulesDocumentBytes);
    if (!source.open(QIODevice::ReadOnly) || source.size() > MaximumBytes) {
        return QVariantMap{{QStringLiteral("error"), QStringLiteral("file")}, {QStringLiteral("count"), 0},
            {QStringLiteral("skippedRules"), 0}, {QStringLiteral("skippedValues"), 0}};
    }
    return importJson(QString::fromUtf8(source.readAll()));
}

QString RoutingRulesController::exportToFile(const QUrl& file) const
{
    QSaveFile target(file.isLocalFile() ? file.toLocalFile() : file.toString());
    if (!target.open(QIODevice::WriteOnly | QIODevice::Truncate)) return QStringLiteral("file");
    const auto bytes = exportJson().toUtf8();
    if (target.write(bytes) != bytes.size() || !target.commit()) return QStringLiteral("file");
    return {};
}

QString RoutingRulesController::validateMatchers(const QString& matchers) const
{
    QString error;
    return parseRule(QStringLiteral("proxy"), matchers, &error) ? QString{} : error;
}

bool RoutingRulesController::reset()
{
    if (journalEnabled_) setJournalEnabled(false);
    // The outcome of the publication is in error() once it has settled.
    (void)commit(*agent::routingRulesPreset("all-vpn"), {}, {}, QStringLiteral("all-vpn"), false);
    settings_->remove(QStringLiteral("RoutingRules"));
    settings_->sync();
    return settings_->status() == QSettings::NoError;
}

void RoutingRulesController::load()
{
    settings_->beginGroup(QStringLiteral("RoutingRules"));
    enabled_ = settings_->value(QStringLiteral("enabled"), false).toBool();
    preset_ = settings_->value(QStringLiteral("preset"), QStringLiteral("all-vpn")).toString();
    const auto stored = settings_->value(QStringLiteral("document")).toString();
    const auto storedFinal = settings_->value(QStringLiteral("final")).toString();
    settings_->endGroup();
    // No rules until the user writes some: everything goes via the VPN.
    document_ = *agent::routingRulesPreset("all-vpn");
    disabled_.clear();
    names_.clear();
    if (stored.isEmpty() && storedFinal == QStringLiteral("direct")) {
        document_.final = agent::RoutingRuleAction::Direct;
    } else if (!stored.isEmpty()) {
        // Stored with exportJson(): the per-rule on/off marks and names come back too.
        if (auto marked = importWithMarks(stored); marked.imported.document) {
            document_ = *marked.imported.document;
            disabled_ = std::move(marked.disabled);
            names_ = std::move(marked.names);
        }
    }
    disabled_.resize(document_.rules.size(), false);
    names_.resize(document_.rules.size());
    // The app is not tied to one country. Older builds started from the
    // Russia-specific sets; a set still exactly as shipped is dropped, while
    // rules the user edited stay theirs.
    if (preset_ == QStringLiteral("russia-direct") || preset_ == QStringLiteral("blocked-only")) {
        const auto shipped = agent::routingRulesPreset(preset_.toStdString());
        if (stored.isEmpty() || (shipped && document_ == *shipped)) document_ = *agent::routingRulesPreset("all-vpn");
        disabled_.resize(document_.rules.size(), false);
        names_.resize(document_.rules.size());
        preset_ = document_.rules.empty() ? QStringLiteral("all-vpn") : QStringLiteral("custom");
        save();
    }
}

void RoutingRulesController::save()
{
    settings_->beginGroup(QStringLiteral("RoutingRules"));
    settings_->setValue(QStringLiteral("enabled"), enabled_);
    settings_->setValue(QStringLiteral("preset"), preset_);
    settings_->setValue(QStringLiteral("final"), actionToString(document_.final));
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
        journalDisablePending_ = true;
        journal_.clear();
        journalSince_ = 0U;
        journalExpiryTimer_.stop();
        journalState_ = agent::TrafficJournalState::Off;
        journalError_.clear();
    }
    emit journalChanged();
    pollJournal();
}

void RoutingRulesController::setJournalActive(const bool active)
{
    journalActive_ = active;
    updateJournalTimer();
    if (active) pollJournal();
}

void RoutingRulesController::updateJournalTimer()
{
    const bool closely = journalActive_ || journalDisablePending_;
    if (!journalFactory_ || (!closely && !journalEnabled_)) {
        journalTimer_.stop();
        return;
    }
    const int interval = closely ? JournalPollMilliseconds : JournalBackgroundPollMilliseconds;
    if (!journalTimer_.isActive() || journalTimer_.interval() != interval) journalTimer_.start(interval);
}

void RoutingRulesController::clearJournal()
{
    journal_.clear();
    journalExpiryTimer_.stop();
    emit journalChanged();
}

void RoutingRulesController::refreshJournal()
{
    pollJournal();
}

QString RoutingRulesController::journalState() const
{
    const auto state = agent::trafficJournalStateName(journalState_);
    return QString::fromLatin1(state.data(), static_cast<qsizetype>(state.size()));
}

void RoutingRulesController::initializeJournalTimers()
{
    journalTimer_.setParent(this);
    journalTimer_.setObjectName(QStringLiteral("journalTimer"));
    connect(&journalTimer_, &QTimer::timeout, this, &RoutingRulesController::pollJournal);
    journalExpiryTimer_.setSingleShot(true);
    connect(&journalExpiryTimer_, &QTimer::timeout, this, [this] {
        if (expireJournalRows()) emit journalChanged();
    });
}

bool RoutingRulesController::expireJournalRows()
{
    const auto now = QDateTime::currentMSecsSinceEpoch();
    const auto cutoff = now - agent::TrafficJournalRetentionMilliseconds;
    auto untilExpiry = static_cast<qint64>(agent::TrafficJournalRetentionMilliseconds);
    const auto removed = journal_.removeIf([&](const QVariant& row) {
        const auto time = row.toMap().value(QStringLiteral("unixMilliseconds")).toLongLong();
        if (time <= cutoff) return true;
        if (time <= now) untilExpiry = (std::min)(untilExpiry, time - cutoff);
        return false;
    });
    if (journal_.isEmpty()) journalExpiryTimer_.stop();
    else journalExpiryTimer_.start(static_cast<int>(untilExpiry));
    return removed != 0;
}

void RoutingRulesController::pollJournal()
{
    if (!journalFactory_ || journalBusy_ || (!journalDisablePending_ && !journalEnabled_)) return;
    // Every poll restates the switch: a restarted service starts with the
    // journal off, and a first request may not have reached it at all.
    const bool enabled = journalEnabled_ && !journalDisablePending_;
    journalDisablePending_ = false;
    const agent::TrafficJournalQuery query{.since = journalSince_, .setEnabled = enabled};
    journalBusy_ = true;
    std::optional<agent::TrafficJournalSnapshot> snapshot;
    try {
        if (!journalClient_) journalClient_ = journalFactory_();
        if (auto* client = journalClient_.get()) {
            snapshot = runAgentCancellation([client, query] { return client->trafficJournal(query); });
        }
    } catch (...) {
        snapshot.reset();
    }
    journalBusy_ = false;
    if (!snapshot && !enabled) {
        // Complete the clear even if the page closed or the switch went back
        // on during the call. The source may still hold the previous rows.
        journalDisablePending_ = true;
        journalState_ = agent::TrafficJournalState::Unavailable;
        journalError_ = QStringLiteral("unavailable");
        updateJournalTimer();
        emit journalChanged();
        return;
    }
    if (journalDisablePending_ || enabled != journalEnabled_) {
        // The responsive call processed user input. Apply pending switch
        // changes before accepting rows or state from this reply.
        QTimer::singleShot(0, this, &RoutingRulesController::pollJournal);
        return;
    }
    updateJournalTimer();
    if (!snapshot) {
        const bool legacyDisconnected = journalGeneration_ == 0U && connected_ && !connected_();
        journalState_ = legacyDisconnected ? agent::TrafficJournalState::NotConnected
                                           : agent::TrafficJournalState::Unavailable;
        journalError_ = legacyDisconnected ? QString{} : QStringLiteral("unavailable");
        emit journalChanged();
        return;
    }
    journalState_ = snapshot->state;
    journalError_ = QString::fromStdString(snapshot->error);
    if (snapshot->generation == 0U && journalState_ == agent::TrafficJournalState::Recording &&
        connected_ && !connected_()) {
        journalState_ = agent::TrafficJournalState::NotConnected;
    }

    const bool restarted = journalNextSequence_ != 0U && (snapshot->generation != journalGeneration_ ||
        snapshot->nextSequence < journalNextSequence_);
    journalGeneration_ = snapshot->generation;
    journalNextSequence_ = snapshot->nextSequence;
    if (restarted || !snapshot->enabled) {
        journal_.clear();
        journalSince_ = 0U;
    }
    if (restarted && query.since != 0U && snapshot->enabled) {
        // This reply used the preceding service's cursor, so it may omit
        // early rows even when the new counter has already passed that cursor.
        journalExpiryTimer_.stop();
        QTimer::singleShot(0, this, &RoutingRulesController::pollJournal);
        emit journalChanged();
        return;
    }

    QVariantList fresh;
    for (const auto& entry : snapshot->entries) {
        journalSince_ = (std::max)(journalSince_, entry.sequence);
        const auto domain = QString::fromStdString(entry.domain);
        const auto destination = QString::fromStdString(entry.destination);
        fresh.push_front(QVariantMap{
            {QStringLiteral("sequence"), QVariant::fromValue<qulonglong>(entry.sequence)},
            {QStringLiteral("unixMilliseconds"), QVariant::fromValue<qlonglong>(entry.unixMilliseconds)},
            {QStringLiteral("time"), QDateTime::fromMSecsSinceEpoch(entry.unixMilliseconds).toString(QStringLiteral("HH:mm:ss"))},
            {QStringLiteral("network"), QString::fromStdString(entry.network).toUpper()},
            {QStringLiteral("destination"), destination},
            {QStringLiteral("domain"), domain},
            {QStringLiteral("target"), domain.isEmpty() ? destination : domain},
            {QStringLiteral("rule"), QString::fromStdString(entry.rule)},
            {QStringLiteral("ruleName"), journalRuleName(entry.rule, entry.unixMilliseconds)},
            {QStringLiteral("outbound"), QString::fromStdString(entry.outbound)},
            {QStringLiteral("app"), QString::fromStdString(entry.app)},
            {QStringLiteral("engine"), QString::fromStdString(entry.engine)},
        });
    }
    if (!fresh.isEmpty()) {
        fresh.append(journal_);
        if (fresh.size() > MaximumJournalRows) fresh.resize(MaximumJournalRows);
        journal_ = std::move(fresh);
    }
    expireJournalRows();
    emit journalChanged();
}

} // namespace devour::app
