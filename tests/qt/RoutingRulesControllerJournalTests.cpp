#include "app/RoutingRulesController.h"
#include "app/ApplicationSplitDraft.h"
#include "app/SplitTunnelController.h"
#ifdef _WIN32
#include "agent/windows/WindowsWireGuardRoutingRules.h"
#endif

#include <QCoreApplication>
#include <QDateTime>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaObject>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>

#include <algorithm>
#include <deque>
#include <iostream>
#include <random>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::app::RoutingRulesController;
using devour::app::SplitTunnelController;
using devour::app::SplitTunnelSettings;

void expect(const bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

struct JournalScript {
    std::deque<std::optional<TrafficJournalSnapshot>> replies;
    std::vector<TrafficJournalQuery> requests;
    std::function<void()> beforeReply;
};

class ScriptedJournalClient final : public ILocalAgentClient {
public:
    explicit ScriptedJournalClient(JournalScript& script) : script_(script) {}

    LocalAgentCapabilities capabilities() override { return {}; }
    LocalAgentResult stageProfile(StageProfileRequest) override { return {}; }

    std::optional<TrafficJournalSnapshot> trafficJournal(const TrafficJournalQuery& query) override
    {
        script_.requests.push_back(query);
        if (script_.beforeReply) script_.beforeReply();
        if (script_.replies.empty()) return std::nullopt;
        auto reply = std::move(script_.replies.front());
        script_.replies.pop_front();
        return reply;
    }

private:
    JournalScript& script_;
};

TrafficJournalEntry tunnelRow(const std::uint64_t sequence, const std::int64_t time)
{
    return {
        .sequence = sequence, .unixMilliseconds = time, .network = "tcp",
        .destination = "192.0.2.19:443", .domain = "site.example", .rule = "tunnel",
        .outbound = "proxy", .app = "sample.exe", .engine = "wireguard",
    };
}

TrafficJournalSnapshot journalReply(const TrafficJournalState state, const std::uint64_t generation,
    const std::uint64_t nextSequence, std::vector<TrafficJournalEntry> entries = {}, std::string error = {})
{
    TrafficJournalSnapshot reply;
    reply.enabled = state != TrafficJournalState::Off;
    reply.nextSequence = nextSequence;
    reply.entries = std::move(entries);
    reply.state = state;
    reply.error = std::move(error);
    reply.generation = generation;
    return reply;
}

void stateAndRows()
{
    JournalScript script;
    bool connected = false;
    RoutingRulesController controller(RoutingRulesController::Publisher{},
        [&script] { return std::make_unique<ScriptedJournalClient>(script); }, [&connected] { return connected; });
    expect(controller.property("journalState").toString() == QStringLiteral("off"), "journal should start off");
    controller.refreshJournal();
    expect(script.requests.empty(), "off journal sent a poll");

    script.replies.push_back(journalReply(TrafficJournalState::NotConnected, 13U, 1U));
    controller.setJournalEnabled(true);
    expect(controller.journalState() == QStringLiteral("not-connected") && controller.journalError().isEmpty(),
        "disconnected reply did not update QML state");

    connected = true;
    script.replies.push_back(journalReply(TrafficJournalState::Unavailable, 13U, 1U, {}, "etw-start-5"));
    controller.refreshJournal();
    expect(controller.journalState() == QStringLiteral("unavailable") &&
        controller.journalError() == QStringLiteral("etw-start-5"), "observer error was not exposed");

    const auto now = QDateTime::currentMSecsSinceEpoch();
    script.replies.push_back(journalReply(TrafficJournalState::Recording, 13U, 3U,
        {tunnelRow(1U, now - TrafficJournalRetentionMilliseconds - 1), tunnelRow(2U, now)}));
    controller.refreshJournal();
    expect(controller.journalState() == QStringLiteral("recording") && controller.journalError().isEmpty(),
        "observer recovery did not clear its previous error");
    const auto rows = controller.journal();
    expect(rows.size() == 1, "controller retained an expired row");
    const auto row = rows.front().toMap();
    expect(row.value(QStringLiteral("sequence")).toULongLong() == 2U &&
        row.value(QStringLiteral("target")) == QStringLiteral("site.example") &&
        row.value(QStringLiteral("app")) == QStringLiteral("sample.exe") &&
        row.value(QStringLiteral("engine")) == QStringLiteral("wireguard") &&
        row.value(QStringLiteral("rule")) == QStringLiteral("tunnel"), "v2 row fields did not reach QML");

    connected = false;
    script.replies.push_back(journalReply(TrafficJournalState::NotConnected, 13U, 3U));
    controller.refreshJournal();
    expect(controller.journalState() == QStringLiteral("not-connected") && controller.journalError().isEmpty(),
        "disconnect did not change the recording state");

    script.replies.push_back(std::nullopt);
    script.replies.push_back(journalReply(TrafficJournalState::Off, 13U, 3U));
    controller.setJournalEnabled(false);
    expect(!controller.journalEnabled() && controller.journalState() == QStringLiteral("unavailable") &&
        !controller.journalError().isEmpty() && controller.journal().isEmpty(),
        "a lost disable reply kept rows or reported a confirmed off state");
    controller.refreshJournal();
    expect(!controller.journalEnabled() && controller.journalState() == QStringLiteral("off") &&
        controller.journalError().isEmpty() && controller.journal().isEmpty() &&
        script.requests.back().setEnabled == false, "disabling did not clear the journal and notify the source");
}

// Leaving the page must not end the recording the user left switched on.
void closedPageKeepsRecording()
{
    JournalScript script;
    RoutingRulesController controller(RoutingRulesController::Publisher{},
        [&script] { return std::make_unique<ScriptedJournalClient>(script); }, [] { return true; });
    auto* timer = controller.findChild<QTimer*>(QStringLiteral("journalTimer"));
    expect(timer && !timer->isActive(), "journal polled before anyone asked for it");
    const auto now = QDateTime::currentMSecsSinceEpoch();
    controller.setJournalActive(true);
    script.replies.push_back(journalReply(TrafficJournalState::Recording, 13U, 2U, {tunnelRow(1U, now)}));
    controller.setJournalEnabled(true);
    const auto closely = timer->interval();
    expect(timer->isActive() && controller.journal().size() == 1, "an open page did not follow the journal");

    controller.setJournalActive(false);
    expect(timer->isActive() && timer->interval() > closely &&
        timer->interval() * 3 < TrafficJournalConsumerGrace.count(),
        "closing the page let the service stop recording");
    script.replies.push_back(journalReply(TrafficJournalState::Recording, 13U, 3U, {tunnelRow(2U, now)}));
    const auto asked = script.requests.size();
    timer->start(1);
    for (int turn = 0; turn < 200 && script.requests.size() == asked; ++turn) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    expect(script.requests.size() > asked && script.requests[asked].setEnabled == true && script.requests[asked].since == 1U &&
        controller.journal().size() == 2, "rows recorded behind a closed page were not kept");
    controller.setJournalActive(true);
    expect(timer->interval() == closely && controller.journal().size() == 2, "reopening the page lost the rows");

    controller.setJournalActive(false);
    script.replies.push_back(journalReply(TrafficJournalState::Off, 13U, 3U));
    controller.setJournalEnabled(false);
    expect(!timer->isActive() && controller.journal().isEmpty() && script.requests.back().setEnabled == false,
        "a journal switched off was still being read");
}

void restartsFromTheBeginning()
{
    JournalScript script;
    const auto now = QDateTime::currentMSecsSinceEpoch();
    RoutingRulesController controller(RoutingRulesController::Publisher{},
        [&script] { return std::make_unique<ScriptedJournalClient>(script); }, [] { return true; });

    script.replies.push_back(journalReply(TrafficJournalState::Recording, 13U, 5U, {tunnelRow(4U, now)}));
    controller.setJournalEnabled(true);
    expect(controller.journal().size() == 1, "initial generation did not deliver rows");

    script.replies.push_back(journalReply(TrafficJournalState::Recording, 14U, 9U, {tunnelRow(8U, now)}));
    script.replies.push_back(journalReply(TrafficJournalState::Recording, 14U, 9U,
        {tunnelRow(1U, now), tunnelRow(8U, now)}));
    controller.refreshJournal();
    expect(controller.journal().isEmpty() && script.requests.back().since == 4U,
        "old journal rows survived a generation change");
    QCoreApplication::processEvents();
    expect(controller.journal().size() == 2 && script.requests.back().since == 0U &&
        script.requests.back().setEnabled == true, "restart did not refetch the new journal from sequence zero");
}

void legacyAndReentrantDisable()
{
    JournalScript script;
    bool connected = false;
    RoutingRulesController controller(RoutingRulesController::Publisher{},
        [&script] { return std::make_unique<ScriptedJournalClient>(script); }, [&connected] { return connected; });
    script.replies.push_back(journalReply(TrafficJournalState::Recording, 0U, 1U));
    controller.setJournalEnabled(true);
    expect(controller.journalState() == QStringLiteral("not-connected"), "v1 did not use the connection probe");

    connected = true;
    const auto now = QDateTime::currentMSecsSinceEpoch();
    auto legacyRow = tunnelRow(3U, now);
    legacyRow.app.clear();
    legacyRow.engine.clear();
    legacyRow.rule = "final";
    script.replies.push_back(journalReply(TrafficJournalState::Recording, 0U, 4U, {legacyRow}));
    controller.refreshJournal();
    expect(controller.journalState() == QStringLiteral("recording") && controller.journal().size() == 1,
        "v1 journal rows were not displayed");

    script.replies.push_back(journalReply(TrafficJournalState::Recording, 0U, 1U));
    script.replies.push_back(journalReply(TrafficJournalState::Recording, 0U, 1U));
    controller.refreshJournal();
    QCoreApplication::processEvents();
    expect(controller.journal().isEmpty() && script.requests.back().since == 0U,
        "legacy sequence rollback did not clear the old cursor");

    bool disableOnNextReply = true;
    script.beforeReply = [&] {
        if (!disableOnNextReply) return;
        disableOnNextReply = false;
        QMetaObject::invokeMethod(&controller, [&controller] { controller.setJournalEnabled(false); },
            Qt::BlockingQueuedConnection);
    };
    script.replies.push_back(journalReply(TrafficJournalState::Recording, 0U, 4U, {legacyRow}));
    script.replies.push_back(journalReply(TrafficJournalState::Off, 0U, 4U));
    controller.refreshJournal();
    QCoreApplication::processEvents();
    expect(controller.journalState() == QStringLiteral("off") && controller.journal().isEmpty() &&
        script.requests.back().setEnabled == false, "a recording reply overrode a newer off request");
}

void quickReenableClearsTheSource()
{
    JournalScript script;
    const auto now = QDateTime::currentMSecsSinceEpoch();
    RoutingRulesController controller(RoutingRulesController::Publisher{},
        [&script] { return std::make_unique<ScriptedJournalClient>(script); }, [] { return true; });
    script.replies.push_back(journalReply(TrafficJournalState::Recording, 13U, 3U, {tunnelRow(2U, now)}));
    controller.setJournalEnabled(true);

    bool toggleOnNextReply = true;
    script.beforeReply = [&] {
        if (!toggleOnNextReply) return;
        toggleOnNextReply = false;
        QMetaObject::invokeMethod(&controller, [&controller] {
            controller.setJournalEnabled(false);
            controller.setJournalEnabled(true);
        }, Qt::BlockingQueuedConnection);
    };
    script.replies.push_back(journalReply(TrafficJournalState::Recording, 13U, 3U));
    script.replies.push_back(journalReply(TrafficJournalState::Off, 13U, 3U));
    script.replies.push_back(journalReply(TrafficJournalState::Recording, 13U, 4U, {tunnelRow(3U, now)}));
    controller.refreshJournal();
    QCoreApplication::processEvents();
    QCoreApplication::processEvents();
    expect(script.requests.size() == 4 && script.requests[2].setEnabled == false &&
        script.requests[3].setEnabled == true && script.requests[3].since == 0U,
        "quick re-enable bypassed the source's disable and clear");
    expect(controller.journalState() == QStringLiteral("recording") && controller.journal().size() == 1 &&
        controller.journal().front().toMap().value(QStringLiteral("sequence")).toULongLong() == 3U,
        "quick re-enable retained the preceding recording's rows");
}

struct RulesScript {
    bool capable{true};
    bool available{true};
    std::vector<SplitTunnelPolicy> applied;
    std::vector<SplitTunnelPolicy> requested;
    LocalAgentError nextError{LocalAgentError::None};
    std::function<void()> duringApply;
};

class ScriptedRulesClient : public ILocalAgentClient {
public:
    explicit ScriptedRulesClient(RulesScript& script) : script_(script) {}

    LocalAgentCapabilities capabilities() override
    {
        return {.available = script_.available, .liveRoutingRulesAvailable = script_.capable};
    }

    LocalAgentResult stageProfile(StageProfileRequest) override { return {}; }

    LocalAgentResult setSplitTunnelPolicy(SplitTunnelPolicy policy) override
    {
        script_.requested.push_back(policy);
        const auto callback = std::exchange(script_.duringApply, {});
        if (callback) callback();
        const auto error = std::exchange(script_.nextError, LocalAgentError::None);
        if (error == LocalAgentError::None) script_.applied.push_back(std::move(policy));
        return {.error = error};
    }

private:
    RulesScript& script_;
};

class ScriptedServiceClient final : public ScriptedRulesClient {
public:
    ScriptedServiceClient(RulesScript& rules, JournalScript& journal) : ScriptedRulesClient(rules), journal_(journal) {}

    std::optional<TrafficJournalSnapshot> trafficJournal(const TrafficJournalQuery& query) override
    {
        return journal_.trafficJournal(query);
    }

private:
    ScriptedJournalClient journal_;
};

void waitForPublication(RoutingRulesController& rules)
{
    if (!rules.applyPending()) return;
    QEventLoop loop;
    QTimer::singleShot(4000, &loop, &QEventLoop::quit);
    QObject::connect(&rules, &RoutingRulesController::changed, &loop, [&] {
        if (!rules.applyPending()) loop.quit();
    });
    loop.exec();
    expect(!rules.applyPending(), "rules publication did not settle");
}

void editingPreservesCompleteRules()
{
    QSettings().clear();
    RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
    const auto direct = QStringLiteral("direct");
    const auto editorText = [&controller](const RoutingRulesDocument& document) {
        const auto json = QString::fromStdString(exportRoutingRulesJson(document));
        expect(controller.importJson(json).value(QStringLiteral("error")).toString().isEmpty() &&
            controller.rules().size() == 1 && controller.exportJson() == json, "rule changed on import");
        return controller.rules().front().toMap().value(QStringLiteral("text")).toString();
    };
    for (const auto count : {std::size_t{256U}, std::size_t{257U}, MaximumRoutingRuleMatchers}) {
        RoutingRule rule{.action = RoutingRuleAction::Direct};
        const auto width = count == MaximumRoutingRuleMatchers ? MaximumRoutingMatcherBytes - 8U : 246U;
        for (auto i = 0U; i < count; ++i) {
            const auto digits = std::to_string(i);
            rule.domains.push_back("keyword:" + std::string(width - digits.size(), 'a') + digits);
        }
        const auto text = editorText({.rules = {rule}});
        const auto original = controller.exportJson();
        expect(controller.updateRule(0, direct, text).isEmpty() && controller.exportJson() == original,
            "editing a long rule discarded matchers");
        if (count == 257U) {
            // The old single-line field stopped just after the 256th comma.
            expect(text.size() > 65536 && !controller.updateRule(0, direct, text.left(65536)).isEmpty() &&
                controller.exportJson() == original, "a clipped list replaced the complete rule");
        }
        if (count == MaximumRoutingRuleMatchers) {
            expect(controller.updateRule(0, direct, text + QStringLiteral(", extra.example")) == QStringLiteral("limits") &&
                controller.exportJson() == original, "oversized edit silently stored a prefix");
        }
        expect(controller.updateRule(0, direct, text.section(QStringLiteral(", "), 0, 0)).isEmpty() &&
            controller.rules().front().toMap().value(QStringLiteral("matchers")).toStringList().size() == 1,
            "intentional shortening of a complete list was refused");
    }

    RoutingRulesDocument mixed{.rules = {{.action = RoutingRuleAction::Direct,
        .domains = {"regexp:^node[0-9]{1,3}$", "domain:example.org", "regexp:^foo bar, baz;qux$", "regexp:abc\\ "},
        .ips = {"10.0.0.0/8"}}}};
    auto text = editorText(mixed);
    expect(text == QStringLiteral("regexp:^node[0-9]{1,3}$\ndomain:example.org\nregexp:^foo bar, baz;qux$\nregexp:abc\\ \n10.0.0.0/8") &&
        controller.updateRule(0, direct, text).isEmpty() &&
        controller.exportJson() == QString::fromStdString(exportRoutingRulesJson(mixed)),
        "saving an unchanged rule split a regexp or swallowed adjacent matchers");
    text.replace(QStringLiteral("{1,3}"), QStringLiteral("{2,4}"));
    mixed.rules.front().domains.front() = "regexp:^node[0-9]{2,4}$";
    expect(controller.updateRule(0, direct, text).isEmpty() &&
        controller.exportJson() == QString::fromStdString(exportRoutingRulesJson(mixed)),
        "editing a regexp changed other matchers");
}

void emptyRulesRoundTripWithoutClearingOnUnsupportedImports()
{
    QSettings().clear();
    RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
    expect(controller.applyPreset(QStringLiteral("all-vpn")).isEmpty() &&
        controller.setFinalAction(QStringLiteral("direct")).isEmpty(), "could not prepare an empty policy");
    const auto empty = controller.exportJson();
    expect(controller.addRule(QStringLiteral("block"), QStringLiteral("example.org")).isEmpty() &&
        controller.setFinalAction(QStringLiteral("proxy")).isEmpty(), "could not prepare rules before import");
    const auto original = controller.exportJson();
    expect(controller.importJson(QStringLiteral(R"({"rules":[]})")).value(QStringLiteral("error")) == QStringLiteral("empty") &&
        controller.exportJson() == original, "an unknown empty list cleared rules");
    expect(controller.importJson(empty).value(QStringLiteral("error")).toString().isEmpty() &&
        controller.rules().isEmpty() && controller.finalAction() == QStringLiteral("direct") &&
        controller.exportJson() == empty, "own empty export failed to restore the complete policy");
}

void quickActionsOverrideOnlyTheSelectedTarget()
{
    struct Scenario {
        QString shadow;
        QString shadowAction;
        QString network;
        QString selected;
        QString chosenAction;
        QString exact;
        bool disabled{false};
    };
    const auto direct = QStringLiteral("direct");
    const auto proxy = QStringLiteral("proxy");
    const auto block = QStringLiteral("block");
    const auto any = QStringLiteral("any");
    const auto folder = QStringLiteral("From journal");
    const Scenario scenarios[]{
        {QStringLiteral("domain:example.org"), direct, any, QStringLiteral("pay.example.org"), proxy,
            QStringLiteral("full:pay.example.org")},
        {QStringLiteral("keyword:example"), proxy, any, QStringLiteral("pay.example.org"), direct,
            QStringLiteral("full:pay.example.org")},
        {QStringLiteral("regexp:^pay\\.example\\.org$"), direct, QStringLiteral("tcp"), QStringLiteral("pay.example.org"),
            block, QStringLiteral("full:pay.example.org")},
        {QStringLiteral("192.0.2.0/24"), proxy, any, QStringLiteral("192.0.2.8:443"), direct, QStringLiteral("192.0.2.8")},
        {QStringLiteral("2001:db8::/64"), direct, any, QStringLiteral("[2001:db8::8]:443"), block,
            QStringLiteral("2001:db8::8")},
        {QStringLiteral("domain:example.org"), direct, any, QStringLiteral("pay.example.org"), block,
            QStringLiteral("full:pay.example.org"), true},
    };
    for (const auto& scenario : scenarios) {
        QSettings().clear();
        RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
        expect(controller.setEnabled(true).isEmpty() &&
            controller.addRule(scenario.shadowAction, scenario.shadow + QStringLiteral("\nfull:control.example"),
                scenario.network).isEmpty() &&
            controller.addRule(scenario.chosenAction, QStringLiteral("full:control.example"), any, folder).isEmpty() &&
            (!scenario.disabled || controller.setRuleEnabled(1, false).isEmpty()), "could not prepare journal shadow");
        const auto original = controller.rules();
        const auto oldPolicy = controller.policy();
        const auto result = controller.applyJournalQuickAction(scenario.selected, folder, scenario.chosenAction);
        const auto updated = controller.rules();
        const auto first = updated.front().toMap();
        const auto policy = controller.policy();
        expect(result.value(QStringLiteral("error")).toString().isEmpty() &&
            result.value(QStringLiteral("added")).toInt() == 1 && result.value(QStringLiteral("folder")).toInt() == 0 &&
            first.value(QStringLiteral("action")) == scenario.chosenAction &&
            first.value(QStringLiteral("matchers")).toStringList() == QStringList{scenario.exact} &&
            first.value(QStringLiteral("network")) == any && first.value(QStringLiteral("enabled")).toBool() &&
            updated.mid(1) == original && oldPolicy && policy &&
            policy->routingRules.size() == oldPolicy->routingRules.size() + 1U &&
            std::equal(policy->routingRules.begin() + 1, policy->routingRules.end(), oldPolicy->routingRules.begin()),
            "journal action was shadowed or changed unrelated saved/applicable entries");

        const auto repeated = controller.applyJournalQuickAction(scenario.selected, folder, scenario.chosenAction);
        expect(repeated.value(QStringLiteral("error")).toString().isEmpty() &&
            repeated.value(QStringLiteral("added")).toInt() == 0 &&
            repeated.value(QStringLiteral("folder")).toInt() == 0 && controller.rules() == updated,
            "repeating a quick action added a duplicate");
    }
}

void quickActionsRefuseWithoutRoomForAnOverride()
{
    QSettings().clear();
    RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
    const RoutingRulesDocument full{.rules = std::vector<RoutingRule>(MaximumRoutingRules,
        RoutingRule{.action = RoutingRuleAction::Direct, .domains = {"domain:example.org"}})};
    const auto input = QString::fromStdString(exportRoutingRulesJson(full));
    expect(controller.importJson(input).value(QStringLiteral("error")).toString().isEmpty() &&
        controller.setEnabled(true).isEmpty(), "could not fill journal rule limit");
    const auto before = controller.exportJson();
    const auto result = controller.applyJournalQuickAction(QStringLiteral("pay.example.org"),
        QStringLiteral("From journal"), QStringLiteral("block"));
    expect(result.value(QStringLiteral("error")) == QStringLiteral("limits") &&
        result.value(QStringLiteral("added")).toInt() == 0 && controller.exportJson() == before,
        "quick action at the rule limit changed an existing entry or reported success");
}

void quickActionsReuseFoldersAndConsiderObservedDestination()
{
    const auto direct = QStringLiteral("direct"), proxy = QStringLiteral("proxy"), any = QStringLiteral("any");
    const auto directName = QStringLiteral("Journal Direct"), vpnName = QStringLiteral("Journal VPN");
    const auto host = QStringLiteral("pay.example.org");
    const auto check = [](const QVariantMap& result, int folder) {
        expect(result.value(QStringLiteral("error")).toString().isEmpty() &&
            result.value(QStringLiteral("folder")).toInt() == folder, "quick action did not save to the intended folder");
    };
    for (const bool contains : {false, true}) {
        QSettings().clear();
        RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
        expect(controller.addRule(direct, QStringLiteral("11.55.69.0/24"), QStringLiteral("tcp")).isEmpty() &&
            controller.addRule(proxy, QStringLiteral("full:other.example"), any, vpnName).isEmpty(),
            "could not prepare observed-address shadow");
        check(controller.applyJournalQuickAction(host, vpnName, proxy,
            contains ? QStringLiteral("11.55.69.9:443") : QStringLiteral("11.55.70.9:443")), 0);
        expect(controller.rules().size() == 3, "a wider subnet could shadow a later answer for the host");
    }
    QSettings().clear();
    {
        RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
        expect(controller.addRule(direct, QStringLiteral("11.55.69.0/24"), any).isEmpty() &&
            controller.addRule(proxy, QStringLiteral("full:other.example"), any, vpnName).isEmpty(),
            "could not prepare an address outside the opposing subnet");
        check(controller.applyJournalQuickAction(QStringLiteral("11.55.70.9:443"), vpnName, proxy), 1);
        expect(controller.rules().size() == 2, "unrelated subnet forced front placement for an address target");
    }
    for (const bool matches : {false, true}) {
        QSettings().clear();
        RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
        expect(controller.addRule(direct, QStringLiteral("11.55.69.9/32\n2001:db8::1/128"), any, directName).isEmpty() &&
            controller.addRule(proxy, QStringLiteral("full:other.example"), any, vpnName).isEmpty(),
            "could not prepare journal folders with single addresses");
        check(controller.applyJournalQuickAction(host, vpnName, proxy,
            matches ? QStringLiteral("[2001:db8::1]:443") : QStringLiteral("11.55.70.9:443")), matches ? 0 : 1);
        expect(controller.rules().size() == (matches ? 3 : 2), "single-address shadow did not use the observed destination");
    }
    QSettings().clear();
    RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
    expect(controller.addRule(direct, QStringLiteral("full:direct.example"), any, directName).isEmpty() &&
        controller.addRule(proxy, QStringLiteral("full:vpn.example"), any, vpnName).isEmpty() &&
        controller.addRule(direct, QStringLiteral("full:pay.example.org"), any, directName).isEmpty() &&
        controller.setRuleEnabled(2, false).isEmpty(), "could not prepare reusable folders");
    check(controller.applyJournalQuickAction(host, vpnName, proxy), 1);
    check(controller.applyJournalQuickAction(host, directName, direct), 0);
    check(controller.applyJournalQuickAction(host, vpnName, proxy), 1);
    check(controller.applyJournalQuickAction(QStringLiteral("vpn.example"), directName, direct), 0);
    check(controller.applyJournalQuickAction(QStringLiteral("direct.example"), vpnName, proxy), 1);
    expect(controller.rules().size() == 3 && !controller.rules().at(2).toMap()[QStringLiteral("enabled")].toBool(),
        "alternating same and different hosts added duplicate folders or touched a disabled rule");

    QSettings().clear();
    RoutingRulesController limited{[](const auto&) { return true; }, {}, {}};
    const RoutingRulesDocument full{.rules = std::vector<RoutingRule>(MaximumRoutingRules - 2,
        RoutingRule{.action = RoutingRuleAction::Direct, .domains = {"domain:unrelated.example"}})};
    expect(limited.importJson(QString::fromStdString(exportRoutingRulesJson(full)))[QStringLiteral("error")].toString().isEmpty() &&
        limited.addRule(direct, QStringLiteral("full:pay.example.org"), any, directName).isEmpty(),
        "could not prepare the one-slot scenario");
    check(limited.applyJournalQuickAction(host, vpnName, proxy), 0);
    check(limited.applyJournalQuickAction(host, directName, direct), 0);
    expect(limited.rules().size() == static_cast<qsizetype>(MaximumRoutingRules - 1),
        "switching the sole exact matcher back consumed another rule slot");
}

void quickActionsContinueInANewFolderWhenOneIsFull()
{
    const auto direct = QStringLiteral("direct");
    const auto folder = QStringLiteral("Journal Direct");
    const auto address = [](const std::size_t index) {
        return QStringLiteral("10.%1.%2.%3").arg(index / 62500U).arg(index / 250U % 250U).arg(index % 250U + 1U);
    };
    const auto sizes = [](const RoutingRulesController& controller) {
        QList<int> result;
        for (const auto& rule : controller.rules()) result.push_back(rule.toMap()[QStringLiteral("count")].toInt());
        return result;
    };
    const auto answer = [](const QVariantMap& result, const int added, const int place) {
        return result.value(QStringLiteral("error")).toString().isEmpty() &&
            result.value(QStringLiteral("added")).toInt() == added && result.value(QStringLiteral("folder")).toInt() == place;
    };
    const auto Full = static_cast<int>(MaximumRoutingRuleMatchers);
    const auto fill = [&](RoutingRulesController& controller, const std::size_t count) {
        QStringList targets;
        for (std::size_t index = 0; index < count; ++index) targets.push_back(address(index));
        expect(answer(controller.addTargetsToFolder(targets, -1, folder, direct), static_cast<int>(count), 0),
            "could not prepare a large folder");
    };
    QSettings().clear();
    {
        RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
        fill(controller, MaximumRoutingRuleMatchers - 1U);
        expect(answer(controller.applyJournalQuickAction(QStringLiteral("last.example"), folder, direct), 1, 0) &&
            sizes(controller) == QList<int>{Full}, "the last free place of a folder was not used");
        // The same target again, now in a full folder.
        expect(answer(controller.applyJournalQuickAction(QStringLiteral("last.example"), folder, direct), 0, 0) &&
            answer(controller.applyJournalQuickAction(address(0U), folder, direct), 0, 0) &&
            answer(controller.addTargetsToFolder({address(1U)}, -1, folder, direct), 0, 0) &&
            sizes(controller) == QList<int>{Full}, "a target the full folder already has was added again");
        // A new one goes on in a folder of the same name, checked first.
        expect(answer(controller.applyJournalQuickAction(QStringLiteral("next.example"), folder, direct), 1, 0) &&
            sizes(controller) == QList<int>{1, Full} &&
            controller.activeRuleNames() == QStringList{folder, folder}, "a full folder refused a quick action");
        expect(answer(controller.applyJournalQuickAction(QStringLiteral("more.example"), folder, direct), 1, 0) &&
            answer(controller.applyJournalQuickAction(QStringLiteral("last.example"), folder, direct), 0, 1) &&
            answer(controller.addTargetsToFolder({QStringLiteral("rows.example")}, -1, folder, direct), 1, 0) &&
            sizes(controller) == QList<int>{3, Full}, "quick actions did not go on in the folder with room");
        // Behind a rule that may decide first the full folder's own copy is no use.
        expect(controller.addRule(QStringLiteral("block"), QStringLiteral("domain:last.example")).isEmpty() &&
            controller.moveRule(2, 1).isEmpty() &&
            answer(controller.applyJournalQuickAction(QStringLiteral("last.example"), folder, direct), 1, 0) &&
            sizes(controller) == QList<int>{4, 1, Full}, "a target was left behind a rule that decides first");
    }
    QSettings().clear();
    RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
    fill(controller, MaximumRoutingRuleMatchers - 1U);
    // Rows picked together stay together: two do not fit in the last place.
    expect(answer(controller.addTargetsToFolder({QStringLiteral("a.example"), QStringLiteral("b.example")}, -1, folder, direct),
        2, 0) && sizes(controller) == QList<int>{2, Full - 1}, "picked rows did not go on in a new folder");
    // The folder the user picked by hand is never swapped for another one.
    expect(controller.addTargetsToFolder({QStringLiteral("c.example"), QStringLiteral("d.example")}, 1, {}, {})
        .value(QStringLiteral("error")).toString() == QStringLiteral("limits") &&
        sizes(controller) == QList<int>{2, Full - 1}, "a picked folder went over its limit");
}

void quickActionsTreatUnknownDestinationAsPossibleSingleAddressShadow()
{
    const auto host = QStringLiteral("pay.example.org");
    const auto folder = QStringLiteral("Journal VPN");
    const auto proxy = QStringLiteral("proxy");
    const auto any = QStringLiteral("any");
    const auto target = QStringLiteral("full:pay.example.org");
    for (const bool unknown : {false, true}) {
        QSettings().clear();
        RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
        expect(controller.setEnabled(true).isEmpty() &&
            controller.addRule(QStringLiteral("direct"), QStringLiteral("11.55.69.9/32"), any).isEmpty() &&
            controller.addRule(proxy, QStringLiteral("full:other.example"), any, folder).isEmpty(),
            "could not prepare an enabled single-address rule before the journal folder");
        const auto original = controller.rules();
        const auto result = controller.applyJournalQuickAction(host, folder, proxy,
            unknown ? QStringLiteral("pay.example.org:443") : QStringLiteral("11.55.70.9:443"));
        const auto updated = controller.rules();
        expect(result.value(QStringLiteral("error")).toString().isEmpty() &&
            result.value(QStringLiteral("added")).toInt() == 1, "journal quick action failed");
        if (unknown) {
            expect(result.value(QStringLiteral("folder")).toInt() == 0 && updated.mid(1) == original &&
                updated.front().toMap().value(QStringLiteral("matchers")).toStringList() == QStringList{target},
                "unknown journal destination reused a folder shadowed by a single address");
        } else {
            expect(result.value(QStringLiteral("folder")).toInt() == 1 && updated.size() == 2 &&
                updated.front() == original.front() &&
                updated.back().toMap().value(QStringLiteral("matchers")).toStringList() ==
                    QStringList{QStringLiteral("full:other.example"), target},
                "different observed IPv4 address prevented journal folder reuse");
        }
    }
}

void foldersCollectJournalTargets()
{
    QSettings().clear();
    const auto publisher = RoutingRulesController::Publisher([](const auto&) { return true; });
    RoutingRulesController controller(publisher, {}, {});
    const auto any = QStringLiteral("any");
    const auto direct = QStringLiteral("direct");
    const auto proxy = QStringLiteral("proxy");
    const auto rule = [&controller](const int index) { return controller.rules().at(index).toMap(); };
    const auto name = [&rule](const int index) { return rule(index).value(QStringLiteral("name")).toString(); };
    const auto count = [&rule](const int index) { return rule(index).value(QStringLiteral("count")).toInt(); };
    const auto field = [](const QVariantMap& result, const char* key) { return result.value(QLatin1String(key)); };

    expect(controller.addRule(proxy, QStringLiteral("example.org"), any, QStringLiteral("  Work\n\tsites ")).isEmpty() &&
        name(0) == QStringLiteral("Work sites") && count(0) == 1, "a rule name was not stored as one clean line");
    expect(controller.addRule(proxy, QStringLiteral("x.example"), any, QString(65, QLatin1Char('n'))) ==
        QStringLiteral("name") && controller.rules().size() == 1, "an overlong rule name was accepted");

    // Journal rows form one folder: ports dropped, a repeated address once.
    auto result = controller.addTargetsToFolder({QStringLiteral("192.0.2.1:443"), QStringLiteral("192.0.2.1:80"),
        QStringLiteral("[2001:db8::1]:443"), QStringLiteral("games.example")}, -1, QStringLiteral("Games"), direct);
    expect(field(result, "error").toString().isEmpty() && field(result, "added").toInt() == 3 &&
        field(result, "folder").toInt() == 0 && controller.rules().size() == 2 && name(0) == QStringLiteral("Games") &&
        rule(0).value(QStringLiteral("action")).toString() == direct && count(0) == 3 &&
        rule(0).value(QStringLiteral("matchers")).toStringList() ==
            QStringList({QStringLiteral("domain:games.example"), QStringLiteral("192.0.2.1"), QStringLiteral("2001:db8::1")}),
        "journal rows did not form one folder at the top");
    // The same name and action is the same folder.
    result = controller.addTargetsToFolder({QStringLiteral("192.0.2.1:443"), QStringLiteral("192.0.2.2:443")}, -1,
        QStringLiteral("Games"), direct);
    expect(field(result, "added").toInt() == 1 && controller.rules().size() == 2 && count(0) == 4,
        "a folder of the same name and action was not reused");
    result = controller.addTargetsToFolder({QStringLiteral("192.0.2.2:443")}, 0, {}, {});
    expect(field(result, "error").toString().isEmpty() && field(result, "added").toInt() == 0 && count(0) == 4,
        "a target already in the folder was added twice");
    // A target another action's rule had moves; its emptied rule goes.
    result = controller.addTargetsToFolder({QStringLiteral("example.org")}, 0, {}, {});
    expect(field(result, "added").toInt() == 1 && field(result, "moved").toInt() == 1 &&
        controller.rules().size() == 1 && count(0) == 5 && controller.activeRuleNames() == QStringList{QStringLiteral("Games")},
        "the newest choice did not take the target over");
    expect(controller.addTargetsToFolder({QStringLiteral("not a target")}, 0, {}, {}).value(QStringLiteral("error"))
        .toString().startsWith(QStringLiteral("invalid:")) && count(0) == 5, "an invalid target changed the folder");

    // Entries leave one at a time; the last one only with the folder.
    expect(controller.removeMatcher(0, QStringLiteral("192.0.2.2")).isEmpty() && count(0) == 4,
        "an entry was not removed from the folder");
    expect(controller.removeMatcher(0, QStringLiteral("192.0.2.2")) == QStringLiteral("index"),
        "a missing entry was reported as removed");
    expect(controller.addRule(proxy, QStringLiteral("vpn.example"), any, QStringLiteral("VPN")).isEmpty() &&
        controller.removeMatcher(1, QStringLiteral("domain:vpn.example")) == QStringLiteral("empty") && count(1) == 1,
        "the last entry left its folder");

    // Names follow their rules through moves, switches, storage and export.
    expect(controller.setRuleEnabled(0, false).isEmpty() && controller.moveRule(1, 0).isEmpty() &&
        controller.renameRule(1, QStringLiteral("Play")).isEmpty() && name(0) == QStringLiteral("VPN") &&
        name(1) == QStringLiteral("Play") && controller.activeRuleNames() == QStringList{QStringLiteral("VPN")},
        "a name did not follow its rule");
    // A turned-off folder decides nothing: filling it leaves the deciding rule alone.
    result = controller.addTargetsToFolder({QStringLiteral("vpn.example")}, 1, {}, {});
    expect(field(result, "added").toInt() == 1 && field(result, "moved").toInt() == 0 && count(0) == 1 &&
        count(1) == 5, "a turned-off folder took an entry from a rule that decides");
    const auto exported = controller.exportJson();
    const auto exportedRules = QJsonDocument::fromJson(exported.toUtf8()).object().value(QStringLiteral("routing"))
        .toObject().value(QStringLiteral("rules")).toArray();
    expect(exportedRules.size() == 2 && exportedRules.at(0).toObject().value(QStringLiteral("ruleTag")).toString() ==
        QStringLiteral("VPN") && exportedRules.at(1).toObject().value(QStringLiteral("ruleTag")).toString() ==
        QStringLiteral("Play") && !exportedRules.at(1).toObject().value(QStringLiteral("enabled")).toBool(true),
        "the export lost a name or an on/off mark");
    RoutingRulesController reloaded(publisher, {}, {});
    expect(reloaded.exportJson() == exported && reloaded.activeRuleNames() == QStringList{QStringLiteral("VPN")},
        "names did not survive a restart");
    expect(controller.applyPreset(QStringLiteral("all-vpn")).isEmpty() && controller.rules().isEmpty() &&
        controller.importJson(exported).value(QStringLiteral("error")).toString().isEmpty() &&
        controller.exportJson() == exported, "names did not survive export and import");
    // A skipped rule does not shift the names of the rules after it.
    const auto partial = controller.importJson(QStringLiteral(
        R"({"routing":{"rules":[{"type":"field","port":"443","outboundTag":"direct","ip":["10.0.0.1"],"ruleTag":"Skipped"},)"
        R"({"type":"field","outboundTag":"direct","domain":["a.example"],"ruleTag":"Kept","enabled":false}]}})"));
    expect(partial.value(QStringLiteral("skippedRules")).toInt() == 1 && controller.rules().size() == 1 &&
        name(0) == QStringLiteral("Kept") && controller.activeRuleNames().isEmpty(),
        "a skipped rule shifted the surviving name or disabled mark");
}

QVariantMap journalFolderNames()
{
    return {{QStringLiteral("direct"), QStringLiteral("Journal direct")}, {QStringLiteral("proxy"), QStringLiteral("Journal VPN")},
        {QStringLiteral("block"), QStringLiteral("Journal blocked")}};
}

// ::ffff:a.b.c.d is the IPv4 address itself.
QPair<QHostAddress, int> subnetOf(const QString& matcher)
{
    const auto subnet = QHostAddress::parseSubnet(matcher);
    return matcher.startsWith(QStringLiteral("::ffff:"))
        ? QPair<QHostAddress, int>{QHostAddress(subnet.first.toIPv4Address()), subnet.second - 96} : subnet;
}

#ifdef _WIN32
// Everything the Windows WireGuard engine decides for these names and addresses,
// or nothing if it does not support such a list.
std::vector<std::vector<int>> windowsDecisions(const RoutingRulesController& controller, const QStringList& hosts,
    const QStringList& addresses)
{
    const auto policy = controller.policy();
    expect(policy.has_value(), "rules are off");
    const auto engine = WindowsWireGuardRoutingRules::compile(*policy, {});
    if (!engine) return {};
    std::vector<std::vector<int>> result;
    const auto code = [](const std::optional<RoutingRuleAction>& action) { return action ? static_cast<int>(*action) : -1; };
    for (const auto& text : addresses) {
        const QHostAddress host(text);
        WireGuardIpAddress address;
        if (host.protocol() == QAbstractSocket::IPv4Protocol) {
            const auto value = host.toIPv4Address();
            for (unsigned index = 0U; index < 4U; ++index)
                address.bytes[index] = static_cast<std::uint8_t>(value >> (24U - 8U * index));
        } else {
            const auto value = host.toIPv6Address();
            address.family = WireGuardAddressFamily::Ipv6;
            for (unsigned index = 0U; index < 16U; ++index) address.bytes[index] = value[static_cast<int>(index)];
        }
        result.push_back({static_cast<int>(engine->addressAction(address, RoutingRuleNetwork::Tcp)),
            static_cast<int>(engine->addressAction(address, RoutingRuleNetwork::Udp))});
        for (const auto& name : hosts) {
            const auto matches = engine->matchName(name.toStdString());
            const auto decided = engine->resolvedDecision(matches, address);
            // Where TCP goes, where UDP goes, whether the name gets no answer.
            const auto blocked = code(RoutingRuleAction::Block);
            result.push_back({decided.blockTcp ? blocked : code(decided.action), decided.blockUdp ? blocked : code(decided.action),
                decided.nameBlocked, engine->blocksNameWithoutAddress(matches)});
        }
    }
    return result;
}
#endif

// The action of the first rule that matches, as the engine decides it.
QString decision(const QVariantList& rules, const QString& host, const QString& address, const QString& network,
    const bool turnedOffToo)
{
    for (const auto& value : rules) {
        const auto rule = value.toMap();
        if (!turnedOffToo && !rule[QStringLiteral("enabled")].toBool()) continue;
        const auto limit = rule[QStringLiteral("network")].toString();
        if (limit != QStringLiteral("any") && limit != network) continue;
        for (const auto& matcher : rule[QStringLiteral("matchers")].toStringList()) {
            const auto text = matcher.section(QLatin1Char(':'), 1);
            const bool matches = matcher.startsWith(QStringLiteral("full:")) ? host == text
                : matcher.startsWith(QStringLiteral("domain:")) ? host == text || host.endsWith(QLatin1Char('.') + text)
                : matcher.startsWith(QStringLiteral("keyword:")) ? host.contains(text)
                : QHostAddress(address).isInSubnet(subnetOf(matcher));
            if (matches) return rule[QStringLiteral("action")].toString();
        }
    }
    return QStringLiteral("final");
}

void singleJournalRulesGatherIntoFolders()
{
    const auto direct = QStringLiteral("direct"), proxy = QStringLiteral("proxy"), block = QStringLiteral("block");
    const auto any = QStringLiteral("any");
    const auto names = journalFolderNames();
    const auto field = [](const QVariantMap& result, const char* key) { return result.value(QLatin1String(key)).toInt(); };
    const auto text = [](const RoutingRulesController& controller, const int index, const char* key) {
        return controller.rules().at(index).toMap().value(QLatin1String(key)).toString();
    };
    {
        // The list from the report: one folder made by 0.6.10 and the single
        // rules older versions left below it.
        QSettings().clear();
        RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
        expect(controller.addRule(direct, QStringLiteral("198.51.100.1\n198.51.100.2"), any, QStringLiteral("Journal direct")).isEmpty() &&
            controller.addRule(direct, QStringLiteral("198.51.100.201")).isEmpty() &&
            controller.addRule(direct, QStringLiteral("shop.example")).isEmpty() &&
            controller.addRule(block, QStringLiteral("ads.example")).isEmpty() &&
            controller.addRule(direct, QStringLiteral("game.example")).isEmpty() &&
            controller.addRule(direct, QStringLiteral("203.0.113.179"), QStringLiteral("tcp")).isEmpty() &&
            controller.addRule(direct, QStringLiteral("cafe.example"), any, QStringLiteral("My own")).isEmpty() &&
            controller.addRule(direct, QStringLiteral("10.0.0.0/8")).isEmpty() &&
            controller.addRule(direct, QStringLiteral("off.example")).isEmpty() && controller.setRuleEnabled(8, false).isEmpty(),
            "could not prepare single journal rules");
        const auto before = controller.rules();
        const auto counted = controller.gatherSingleRules(names, false);
        expect(field(counted, "gathered") == 3 && controller.rules() == before, "counting changed the rules");
        const auto result = controller.gatherSingleRules(names);
        expect(result[QStringLiteral("error")].toString().isEmpty() && field(result, "gathered") == 3 &&
            field(result, "folders") == 1 && field(result, "left") == 1 && controller.rules().size() == 6 &&
            controller.rules().front().toMap()[QStringLiteral("count")].toInt() == 5 &&
            text(controller, 1, "action") == block && text(controller, 2, "network") == QStringLiteral("tcp") &&
            text(controller, 3, "name") == QStringLiteral("My own") && !controller.rules().at(5).toMap()[QStringLiteral("enabled")].toBool(),
            "old single rules did not join the journal folder, or a rule of the user's own did");
        expect(field(controller.gatherSingleRules(names, false), "gathered") == 0, "gathering again was offered");
        RoutingRulesController reloaded{[](const auto&) { return true; }, {}, {}};
        expect(reloaded.rules() == controller.rules(), "gathered rules did not survive a restart");
    }
    {
        // A VPN name between two addresses may be the name of either one, so
        // neither address passes it: a second folder is made instead.
        QSettings().clear();
        RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
        for (const auto& [action, target] : {std::pair{direct, "192.0.2.1"}, {direct, "192.0.2.2"}, {proxy, "vpn.example"},
                 {direct, "192.0.2.3"}, {direct, "192.0.2.4"}, {direct, "vpn.example"}, {direct, "free.example"}})
            expect(controller.addRule(action, QLatin1String(target)).isEmpty(), "could not prepare a barrier");
        const auto result = controller.gatherSingleRules(names);
        expect(field(result, "gathered") == 6 && field(result, "folders") == 2 && field(result, "left") == 1 &&
            controller.rules().size() == 3 && text(controller, 0, "name") == QStringLiteral("Journal direct") &&
            text(controller, 1, "action") == proxy && text(controller, 2, "name") == QStringLiteral("Journal direct 2") &&
            controller.rules().at(0).toMap()[QStringLiteral("matchers")].toStringList() ==
                QStringList({QStringLiteral("domain:free.example"), QStringLiteral("192.0.2.1"), QStringLiteral("192.0.2.2")}),
            "rules passed a rule that may decide for the same connection");
    }
    {
        // The same address in its two notations: the block stays above.
        QSettings().clear();
        RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
        for (const auto& [action, target] : {std::pair{direct, "203.0.113.8"}, {block, "::ffff:cb00:7107"},
                 {direct, "203.0.113.7"}, {direct, "203.0.113.9"}})
            expect(controller.addRule(action, QLatin1String(target)).isEmpty(), "could not prepare a mapped address");
        (void)controller.gatherSingleRules(names);
        expect(decision(controller.rules(), {}, QStringLiteral("203.0.113.7"), QStringLiteral("tcp"), false) == block,
            "an address passed the block of its other notation");
    }
    {
        // An address blocked for one transport keeps its site in the VPN on
        // Windows, so sites and addresses are gathered apart, in their order.
        QSettings().clear();
        RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
        expect(controller.addRule(block, QStringLiteral("203.0.113.7"), QStringLiteral("udp")).isEmpty(), "transport block");
        for (const auto* target : {"203.0.113.8", "foo.example", "other.example", "203.0.113.7", "203.0.113.9"})
            expect(controller.addRule(direct, QLatin1String(target)).isEmpty(), "could not prepare a transport block");
        const auto result = controller.gatherSingleRules(names);
        expect(field(result, "gathered") == 4 && field(result, "folders") == 2 && field(result, "left") == 1 &&
            controller.rules().at(1).toMap()[QStringLiteral("matchers")].toStringList() == QStringList{QStringLiteral("203.0.113.8")} &&
            controller.rules().at(2).toMap()[QStringLiteral("matchers")].toStringList() ==
                QStringList({QStringLiteral("domain:foo.example"), QStringLiteral("domain:other.example")}),
            "an address passed or joined a site in a list with a transport block");
    }
    // Whatever the list, every connection keeps its path.
    std::mt19937 random(20261224U);
    const auto pick = [&random](const QStringList& from) { return from.at(static_cast<qsizetype>(random() % from.size())); };
    const QStringList hosts{QStringLiteral("a.example"), QStringLiteral("x.a.example"), QStringLiteral("b.example"),
        QStringLiteral("y.x.a.example"), QStringLiteral("ba.example"), QStringLiteral("c.test")};
    const QStringList addresses{QStringLiteral("192.0.2.1"), QStringLiteral("192.0.2.2"), QStringLiteral("198.51.100.7"),
        QStringLiteral("2001:db8::1")};
    // The same addresses as rules may write them.
    const QStringList written = addresses + QStringList{QStringLiteral("::ffff:c000:201"), QStringLiteral("::ffff:c633:6407")};
    int gathered = 0;
    int compared = 0;
    QSettings().clear();
    RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
    expect(controller.setEnabled(true).isEmpty(), "could not turn the rules on");
    for (int round = 0; round < 100; ++round) {
        QJsonArray list;
        const int size = 4 + static_cast<int>(random() % 11U);
        for (int index = 0; index < size; ++index) {
            const auto kind = random() % 12U;
            const bool transport = random() % 5U == 0U;
            const auto action = transport && round % 4 != 0 ? block : pick({direct, direct, proxy, block});
            const auto matcher = kind < 5U ? pick(hosts) : kind < 7U ? QStringLiteral("full:") + pick(hosts)
                : kind < 10U ? pick(written) : kind == 10U ? QStringLiteral("192.0.2.0/24") : QStringLiteral("keyword:exam");
            QJsonObject rule{{QStringLiteral("type"), QStringLiteral("field")}, {QStringLiteral("outboundTag"), action},
                {kind < 7U || kind == 11U ? QStringLiteral("domain") : QStringLiteral("ip"),
                    QJsonArray{kind < 5U ? QStringLiteral("domain:") + matcher : matcher}}};
            if (transport) rule.insert(QStringLiteral("network"), pick({QStringLiteral("tcp"), QStringLiteral("udp")}));
            if (random() % 6U == 0U) rule.insert(QStringLiteral("ruleTag"), names[action].toString());
            if (random() % 7U == 0U) rule.insert(QStringLiteral("enabled"), false);
            list.append(rule);
        }
        const auto imported = controller.importJson(QString::fromUtf8(QJsonDocument(list).toJson(QJsonDocument::Compact)));
        expect(imported[QStringLiteral("error")].toString().isEmpty() && controller.rules().size() == size,
            "could not prepare random rules");
        const auto before = controller.rules();
#ifdef _WIN32
        const auto engineBefore = windowsDecisions(controller, hosts, addresses);
#endif
        const auto result = controller.gatherSingleRules(names);
        expect(result[QStringLiteral("error")].toString().isEmpty(), "random rules were not gathered");
#ifdef _WIN32
        const auto engineAfter = windowsDecisions(controller, hosts, addresses);
        if (engineAfter != engineBefore) {
            const auto show = [](const char* title, const QVariantList& rules) {
                std::cerr << title << '\n';
                for (const auto& value : rules) {
                    const auto rule = value.toMap();
                    std::cerr << "  " << rule[QStringLiteral("action")].toString().toStdString() << ' '
                              << rule[QStringLiteral("network")].toString().toStdString() << ' '
                              << (rule[QStringLiteral("enabled")].toBool() ? "on " : "off ")
                              << rule[QStringLiteral("matchers")].toStringList().join(QStringLiteral(", ")).toStdString() << '\n';
                }
            };
            show("before:", before);
            show("after:", controller.rules());
            for (std::size_t row = 0U; row < engineBefore.size() && row < engineAfter.size(); ++row) {
                if (engineBefore[row] == engineAfter[row]) continue;
                const auto perAddress = static_cast<std::size_t>(hosts.size()) + 1U;
                std::cerr << addresses.at(static_cast<qsizetype>(row / perAddress)).toStdString() << ' '
                          << (row % perAddress == 0U ? std::string("address") : hosts.at(static_cast<qsizetype>(row % perAddress - 1U)).toStdString());
                for (const auto part : engineBefore[row]) std::cerr << ' ' << part;
                std::cerr << " ->";
                for (const auto part : engineAfter[row]) std::cerr << ' ' << part;
                std::cerr << '\n';
            }
        }
        expect(engineAfter == engineBefore, "gathering changed a decision of the Windows engine");
        if (!engineBefore.empty() && field(result, "gathered") > 0) ++compared;
#endif
        gathered += field(result, "gathered");
        const auto after = controller.rules();
        for (const auto& host : hosts + QStringList{QString{}})
            for (const auto& address : addresses)
                for (const auto& network : {QStringLiteral("tcp"), QStringLiteral("udp")})
                    for (const bool turnedOffToo : {false, true})
                        expect(decision(before, host, address, network, turnedOffToo) ==
                            decision(after, host, address, network, turnedOffToo), "gathering changed where a connection goes");
    }
    std::cout << "random lists: " << gathered << " rules gathered, " << compared << " lists compared by the engine\n";
    expect(gathered > 150, "random lists hardly gathered anything");
#ifdef _WIN32
    expect(compared > 30, "the Windows engine hardly compared anything");
#endif

    // The largest list stays quick.
    QSettings().clear();
    RoutingRulesController large{[](const auto&) { return true; }, {}, {}};
    RoutingRulesDocument document;
    for (std::size_t index = 0U; index < MaximumRoutingRules; ++index) {
        RoutingRule rule{.action = index % 300U == 299U ? RoutingRuleAction::Proxy : RoutingRuleAction::Direct};
        if (index % 300U == 299U) {
            for (unsigned entry = 0U; entry < 4000U; ++entry)
                rule.ips.push_back("10." + std::to_string(index / 300U) + "." + std::to_string(entry / 250U) + "." + std::to_string(entry % 250U));
        } else {
            rule.ips.push_back("172.16." + std::to_string(index / 250U) + "." + std::to_string(index % 250U));
        }
        document.rules.push_back(std::move(rule));
    }
    expect(large.importJson(QString::fromStdString(exportRoutingRulesJson(document)))[QStringLiteral("error")].toString().isEmpty(),
        "could not prepare the largest list");
    QElapsedTimer clock;
    clock.start();
    const auto counted = large.gatherSingleRules(names, false);
    std::cout << "gathering " << field(counted, "gathered") << " of " << MaximumRoutingRules << " rules took "
              << clock.elapsed() << " ms\n";
    expect(field(counted, "gathered") == 1021 && field(counted, "folders") == 1, "the largest list was not gathered");
}

void compoundImportsPreserveDevourMarksAndRefuseForeignDocuments()
{
    QSettings settings;
    settings.clear();
    settings.sync();
    RoutingRulesController controller{[](const auto&) { return true; }, {}, {}};
    const auto maxLengthName = QStringLiteral("\U0001f4c1").repeated(31) + QStringLiteral(" A");
    expect(controller.addRule(QStringLiteral("direct"), QStringLiteral("files.example\n8.8.8.0/24"),
        QStringLiteral("any"), maxLengthName).isEmpty() && controller.setRuleEnabled(0, false).isEmpty(),
        "could not create a named, disabled mixed rule");
    const auto v1 = controller.exportJson();
    expect(QJsonDocument::fromJson(v1.toUtf8()).object().value(QStringLiteral("devour")).toObject()
        .value(QStringLiteral("version")).toInt() == 1 &&
        controller.importJson(v1).value(QStringLiteral("error")).toString().isEmpty() &&
        controller.exportJson() == v1, "version 1 mixed rule lost its name or disabled mark");
    expect(controller.addRule(QStringLiteral("block"), QStringLiteral("chat.example\n2001:db8::/32"),
        QStringLiteral("tcp"), QStringLiteral("Chat")).isEmpty(), "could not create a named TCP mixed rule");
    const auto exported = controller.exportJson();
    auto root = QJsonDocument::fromJson(exported.toUtf8()).object();
    expect(root.value(QStringLiteral("devour")).toObject().value(QStringLiteral("version")).toInt() == 2 &&
        controller.importJson(exported).value(QStringLiteral("error")).toString().isEmpty() &&
        controller.exportJson() == exported && controller.activeRuleNames() == QStringList{QStringLiteral("Chat")},
        "version 2 mixed rules lost their names, disabled mark or transport");
    auto routing = root.value(QStringLiteral("routing")).toObject();
    auto rules = routing.value(QStringLiteral("rules")).toArray();
    const auto emptyRule = QJsonObject{{QStringLiteral("type"), QStringLiteral("field")},
        {QStringLiteral("outboundTag"), QStringLiteral("direct")},
        {QStringLiteral("domain"), QJsonArray{QStringLiteral("ext:foreign:test")}}};
    rules.prepend(emptyRule);
    routing.insert(QStringLiteral("rules"), rules);
    root.insert(QStringLiteral("routing"), routing);
    auto result = controller.importJson(QString::fromUtf8(QJsonDocument(root).toJson()));
    expect(result.value(QStringLiteral("error")).toString() == QStringLiteral("compound") &&
        controller.exportJson() == exported, "a marked export with a skipped rule granted OR semantics");

    root.insert(QStringLiteral("outbounds"), QJsonArray{});
    result = controller.importJson(QString::fromUtf8(QJsonDocument(root).toJson()));
    expect(result.value(QStringLiteral("error")).toString() == QStringLiteral("compound") &&
        controller.exportJson() == exported, "foreign compound rule with copied marker changed the editor");
    result = controller.importJson(QStringLiteral(R"({"routing":{"domainStrategy":"IPOnDemand","rules":[
        {"type":"field","domains":["full:pay.example.org"],"ip":["11.55.66.0/24"],"outboundTag":"proxy"},
        {"type":"field","domain":["domain:example.org"],"outboundTag":"direct"}]}})"));
    RoutingRulesController reloaded{[](const auto&) { return true; }, {}, {}};
    expect(result.value(QStringLiteral("error")) == QStringLiteral("compound") &&
        controller.exportJson() == exported && reloaded.exportJson() == exported,
        "foreign protective compound rule was dropped from a partially imported policy");
}

void publishesLiveAndCoalescesEdits()
{
    QSettings settings;
    settings.clear();
    settings.sync();
    auto snapshot = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController split(snapshot);
    RulesScript script;
    RoutingRulesController rules(&split, [&] { return std::make_unique<ScriptedRulesClient>(script); },
        [] { return true; });
    int restarts = 0;
    QObject::connect(&split, &SplitTunnelController::policyUpdated, &rules, [&] { ++restarts; });

    expect(rules.setEnabled(true).isEmpty() &&
        rules.addRule(QStringLiteral("direct"), QStringLiteral("a.example")).isEmpty() &&
        rules.addRule(QStringLiteral("block"), QStringLiteral("b.example"), QStringLiteral("tcp")).isEmpty() &&
        rules.moveRule(1, 0).isEmpty() &&
        rules.updateRule(0, QStringLiteral("block"), QStringLiteral("b.example"), QStringLiteral("udp")).isEmpty() &&
        rules.setFinalAction(QStringLiteral("direct")).isEmpty(), "queued edits were rejected");
    expect(rules.applyPending() && rules.appliedRevision() == 0U && script.requested.empty(),
        "edited rules applied before the coalescing window");
    waitForPublication(rules);
    expect(script.applied.size() == 1U && script.applied.back().routingRulesEnabled &&
        script.applied.back().routingFinal == RoutingRuleAction::Direct &&
        script.applied.back().routingRules.size() == 2U &&
        script.applied.back().routingRules.front().network == RoutingRuleNetwork::Udp &&
        script.applied.back().routingRules.front().action == RoutingRuleAction::Block &&
        script.applied.back().routingRules.back().action == RoutingRuleAction::Direct &&
        snapshot->policy() == script.applied.back() && rules.appliedRevision() == 1U &&
        !rules.reconnectRequired(), "coalesced live policy lost a change or requested a reconnect");

    expect(rules.setRuleEnabled(0, false).isEmpty() && rules.removeRule(1).isEmpty(),
        "rule toggle and deletion were rejected");
    waitForPublication(rules);
    expect(script.applied.size() == 2U && script.applied.back().routingRules.empty() &&
        script.applied.back().routingFinal == RoutingRuleAction::Direct &&
        rules.appliedRevision() == 2U, "disabled and deleted rules reached the applied policy");

    expect(rules.setEnabled(false).isEmpty(), "master Off was rejected");
    waitForPublication(rules);
    expect(script.applied.size() == 3U && script.applied.back() == SplitTunnelPolicy{} &&
        snapshot->snapshot().noIntentReleaseAllowed && rules.appliedRevision() == 3U,
        "master Off did not restore the plain connection snapshot");

    const auto imported = rules.importJson(QStringLiteral(
        R"([{"type":"field","domain":["full:import.example"],"outboundTag":"block","enabled":false},)"
        R"({"type":"field","ip":["192.168.77.66"],"outboundTag":"block","network":"tcp"}])"));
    expect(imported.value(QStringLiteral("error")).toString().isEmpty() &&
        rules.setEnabled(true).isEmpty(), "import or master On was rejected");
    waitForPublication(rules);
    expect(script.applied.size() == 4U && script.applied.back().routingRules.size() == 1U &&
        script.applied.back().routingRules.front().network == RoutingRuleNetwork::Tcp &&
        snapshot->policy() == script.applied.back() && !rules.reconnectRequired() &&
        rules.appliedRevision() == 4U, "import or second master On lost the effective policy");

    script.nextError = LocalAgentError::RoutingRulesApplyFailed;
    expect(rules.setFinalAction(QStringLiteral("direct")).isEmpty(), "failing update was not queued");
    waitForPublication(rules);
    expect(rules.error() == QStringLiteral("routing_rules_apply_failed") && !rules.reconnectRequired() &&
        snapshot->policy() == script.applied.back() && rules.appliedRevision() == 4U,
        "rejected apply advanced the snapshot/revision or asked to reconnect");

    script.duringApply = [&] {
        QMetaObject::invokeMethod(&rules, [&] {
            (void)rules.setEnabled(true);
            (void)rules.setRuleEnabled(0, true);
        }, Qt::BlockingQueuedConnection);
    };
    expect(rules.setEnabled(false).isEmpty(), "second master Off was rejected");
    waitForPublication(rules);
    expect(script.applied.size() == 6U && script.applied[4] == SplitTunnelPolicy{} &&
        script.applied.back().routingRulesEnabled && script.applied.back().routingRules.size() == 2U &&
        script.applied.back().routingFinal == RoutingRuleAction::Direct &&
        rules.appliedRevision() == 6U && snapshot->policy() == script.applied.back() &&
        rules.error().isEmpty() && !rules.reconnectRequired() && restarts == 0,
        "a late apply lost a newer edit or emitted the legacy restart signal");

    script.nextError = LocalAgentError::RoutingRulesRollbackFailed;
    expect(rules.setEnabled(false).isEmpty(), "failure to restore was not queued");
    waitForPublication(rules);
    expect(rules.error() == QStringLiteral("routing_rules_rollback_failed") && !rules.reconnectRequired() &&
        snapshot->policy() == script.applied.back() && !snapshot->validationError().empty() &&
        rules.appliedRevision() == 6U && restarts == 0,
        "failed rollback authorized a new snapshot or silently scheduled a restart");
}

// Rows of a journal: when each connection was decided and by which rule.
class DecisionLog {
public:
    explicit DecisionLog(JournalScript& script) : script_(script) {}

    // A moment of its own: no edit happens within the same millisecond.
    static qint64 moment()
    {
        QThread::msleep(3);
        const auto now = QDateTime::currentMSecsSinceEpoch();
        QThread::msleep(3);
        return now;
    }
    void start(RoutingRulesController& rules)
    {
        script_.replies.push_back(journalReply(TrafficJournalState::Recording, 13U, 1U));
        rules.setJournalEnabled(true);
    }
    // Delivers the rows and answers with the names they got, joined by commas.
    QString names(RoutingRulesController& rules, const std::vector<std::pair<qint64, std::string>>& rows)
    {
        std::vector<TrafficJournalEntry> entries;
        for (const auto& [time, rule] : rows) {
            entries.push_back(tunnelRow(++sequence_, time));
            entries.back().rule = rule;
        }
        script_.replies.push_back(journalReply(TrafficJournalState::Recording, 13U, sequence_ + 1U, std::move(entries)));
        rules.refreshJournal();
        QStringList result;
        for (auto number = sequence_ - rows.size() + 1U; number <= sequence_; ++number)
            result.push_back(name(rules, number));
        return result.join(QLatin1Char(','));
    }
    static QString name(const RoutingRulesController& rules, const std::uint64_t sequence)
    {
        for (const auto& value : rules.journal()) {
            const auto row = value.toMap();
            if (row.value(QStringLiteral("sequence")).toULongLong() == sequence)
                return row.value(QStringLiteral("ruleName")).toString();
        }
        return QStringLiteral("<no row>");
    }

private:
    JournalScript& script_;
    std::uint64_t sequence_{0U};
};

void journalRowsKeepTheNameOfTheRuleThatDecided()
{
    QSettings settings;
    settings.clear();
    settings.sync();
    const auto direct = QStringLiteral("direct"), any = QStringLiteral("any");
    auto snapshot = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController split(snapshot);
    RulesScript script;
    JournalScript journal;
    RoutingRulesController rules(&split, [&] { return std::make_unique<ScriptedServiceClient>(script, journal); },
        [] { return true; });
    expect(rules.addRule(direct, QStringLiteral("music.example"), any, QStringLiteral("Music")).isEmpty() &&
        rules.addRule(direct, QStringLiteral("calls.example"), any, QStringLiteral("Calls")).isEmpty() &&
        rules.addRule(QStringLiteral("block"), QStringLiteral("ads.example")).isEmpty() &&
        rules.setEnabled(true).isEmpty(), "could not prepare the named rules");
    waitForPublication(rules);
    DecisionLog log(journal);
    log.start(rules);
    const auto first = log.moment();
    expect(log.names(rules, {{first, "u1"}, {first, "u2"}, {first, "u3"}, {first, "u4"}, {first, "final"}, {first, "ux"}}) ==
        QStringLiteral("Music,Calls,,,,"), "a journal row did not get the name of its rule");

    // Turning a rule off renumbers the ones after it.
    qint64 switching = 0;
    script.duringApply = [&] { switching = DecisionLog::moment(); };
    expect(rules.setRuleEnabled(0, false).isEmpty() && rules.applyPending(), "could not turn a rule off");
    const auto waiting = log.moment();
    waitForPublication(rules);
    const auto second = log.moment();
    expect(switching != 0 && log.names(rules, {{waiting, "u1"}, {switching, "u1"}, {second, "u1"}, {second, "u2"}}) ==
        QStringLiteral("Music,,Calls,"), "a row was named by rules that did not decide it");
    expect(log.name(rules, 1U) == QStringLiteral("Music") && log.name(rules, 2U) == QStringLiteral("Calls"),
        "an edit renamed the rows already in the journal");

    // The order of the rules, then a name alone: nothing is sent for a name.
    expect(rules.moveRule(2, 1).isEmpty(), "could not move a rule");
    waitForPublication(rules);
    const auto moved = log.moment();
    const auto sent = script.requested.size();
    expect(rules.renameRule(2, QStringLiteral("Phone")).isEmpty() && !rules.applyPending() &&
        script.requested.size() == sent, "a new name was sent to the service");
    const auto renamed = log.moment();
    expect(log.names(rules, {{second, "u1"}, {moved, "u1"}, {moved, "u2"}, {renamed, "u1"}, {renamed, "u2"}}) ==
        QStringLiteral("Calls,,Calls,,Phone"), "a move or a rename reached the wrong rows");

    // The service kept the rules it had.
    script.nextError = LocalAgentError::RoutingRulesApplyFailed;
    script.duringApply = [&] { switching = DecisionLog::moment(); };
    expect(rules.removeRule(1).isEmpty(), "could not remove a rule");
    waitForPublication(rules);
    const auto refused = log.moment();
    expect(rules.error() == QStringLiteral("routing_rules_apply_failed") &&
        rules.activeRuleNames() == QStringList{QStringLiteral("Phone")} &&
        log.names(rules, {{switching, "u2"}, {refused, "u1"}, {refused, "u2"}}) == QStringLiteral(",,Phone"),
        "rules that were never applied named a connection");
    // After this nobody can tell which rules are in use.
    script.nextError = LocalAgentError::RoutingRulesRollbackFailed;
    expect(rules.setFinalAction(direct).isEmpty(), "could not change the final action");
    waitForPublication(rules);
    const auto unknown = log.moment();
    expect(log.names(rules, {{refused, "u2"}, {unknown, "u1"}, {unknown, "u2"}}) == QStringLiteral("Phone,,"),
        "a connection was named by a guess");
    // The next set that is applied is certain again.
    expect(rules.setFinalAction(QStringLiteral("proxy")).isEmpty(), "could not change the final action back");
    waitForPublication(rules);
    expect(rules.error().isEmpty() && log.names(rules, {{log.moment(), "u1"}}) == QStringLiteral("Phone"),
        "names did not come back with the next applied rules");
}

// Without live changes the tunnel goes on with the rules it started with, and
// takes the new ones at a moment the app does not see.
void journalRowsAreNotNamedAcrossAPendingReconnect()
{
    QSettings().clear();
    JournalScript journal;
    bool connected = false;
    std::vector<std::optional<SplitTunnelPolicy>> bound;
    const auto direct = QStringLiteral("direct"), any = QStringLiteral("any");
    const auto make = [&] {
        return std::make_unique<RoutingRulesController>(
            [&](const std::optional<SplitTunnelPolicy>& policy) { bound.push_back(policy); return true; },
            [&] { return std::make_unique<ScriptedJournalClient>(journal); }, [&] { return connected; });
    };
    {
        const auto rules = make();
        expect(rules->addRule(direct, QStringLiteral("music.example"), any, QStringLiteral("Music")).isEmpty() &&
            rules->addRule(direct, QStringLiteral("calls.example"), any, QStringLiteral("Calls")).isEmpty() &&
            rules->setEnabled(true).isEmpty(), "could not prepare the named rules");
        connected = true;
        rules->connectionChanged();
        DecisionLog log(journal);
        log.start(*rules);
        const auto before = log.moment();
        expect(rules->setRuleEnabled(0, false).isEmpty() && rules->reconnectRequired(), "reconnect fixture");
        const auto after = log.moment();
        expect(rules->renameRule(1, QStringLiteral("Phone")).isEmpty() && rules->reconnectRequired(),
            "a new name hid that the tunnel still runs other rules");
        const auto renamed = log.moment();
        expect(log.names(*rules, {{before, "u1"}, {after, "u1"}, {renamed, "u1"}}) == QStringLiteral("Music,,"),
            "rules that wait for a reconnect named a connection");
        connected = false;
        rules->connectionChanged();
        connected = true;
        rules->connectionChanged();
        expect(!rules->reconnectRequired() && log.names(*rules, {{log.moment(), "u1"}}) == QStringLiteral("Phone"),
            "the new connection did not get the names of its rules");
    }
    // The app opens beside a running tunnel.
    const auto rules = make();
    DecisionLog log(journal);
    log.start(*rules);
    expect(log.names(*rules, {{log.moment(), "u1"}}) == QStringLiteral("Phone"), "an adopted session lost the names");
}

void resetLeavesNoRules()
{
    QSettings().clear();
    const auto stored = [] {
        QSettings settings;
        settings.beginGroup(QStringLiteral("RoutingRules"));
        return settings.allKeys();
    };
    JournalScript journal;
    std::vector<std::optional<SplitTunnelPolicy>> bound;
    bool writable = true;
    const auto make = [&] {
        return std::make_unique<RoutingRulesController>(
            [&](const std::optional<SplitTunnelPolicy>& policy) { bound.push_back(policy); return writable; },
            [&] { return std::make_unique<ScriptedJournalClient>(journal); }, [] { return false; });
    };
    const auto isDefault = [](const RoutingRulesController& rules) {
        return !rules.enabled() && rules.rules().isEmpty() && rules.preset() == QStringLiteral("all-vpn") &&
            rules.finalAction() == QStringLiteral("proxy") && !rules.journalEnabled() && rules.journal().isEmpty();
    };
    {
        const auto rules = make();
        expect(rules->addRule(QStringLiteral("direct"), QStringLiteral("a.example"), QStringLiteral("any"),
            QStringLiteral("Games")).isEmpty() && rules->setFinalAction(QStringLiteral("direct")).isEmpty() &&
            rules->setEnabled(true).isEmpty() && bound.back() && !stored().isEmpty(), "could not prepare rules to reset");
        DecisionLog log(journal);
        log.start(*rules);
        (void)log.names(*rules, {{log.moment(), "u1"}});
        journal.replies.push_back(journalReply(TrafficJournalState::Off, 13U, 3U));
        expect(rules->reset() && rules->error().isEmpty() && isDefault(*rules) && !bound.back() && stored().isEmpty() &&
            journal.requests.back().setEnabled == false, "a reset kept rules, their policy or the journal");
        expect(rules->reset() && stored().isEmpty(), "a repeated reset stored something");
    }
    expect(isDefault(*make()) && stored().isEmpty(), "rules came back after a restart");
    // The rules are gone even if the policy could not be replaced yet.
    const auto rules = make();
    expect(rules->addRule(QStringLiteral("direct"), QStringLiteral("a.example")).isEmpty() &&
        rules->setEnabled(true).isEmpty(), "could not prepare rules to reset");
    writable = false;
    expect(rules->reset() && rules->error() == QStringLiteral("storage") && isDefault(*rules) && stored().isEmpty(),
        "a refused policy brought the rules back or hid the refusal");
}

void oldAgentNeedsReconnect()
{
    QSettings settings;
    settings.clear();
    settings.sync();
    auto snapshot = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController split(snapshot);
    RulesScript script{.capable = false, .available = false};
    bool connected = true;
    std::vector<SplitTunnelPolicy> offlineAdmissions;
    split.setRuntimePolicyAdmission([&](const SplitTunnelPolicy& policy) {
        offlineAdmissions.push_back(policy);
        return QString{};
    });
    RoutingRulesController rules(&split, [&] { return std::make_unique<ScriptedRulesClient>(script); },
        [&] { return connected; });
    expect(rules.setEnabled(true).isEmpty(), "rule enable was rejected");
    waitForPublication(rules);
    expect(rules.error() == QStringLiteral("admission") && !rules.reconnectRequired(),
        "agent transport failure was classified as a legacy agent");

    script.available = true;
    expect(rules.setEnabled(true).isEmpty(), "retry against old agent was rejected");
    waitForPublication(rules);
    expect(rules.reconnectRequired() && rules.error().isEmpty() && rules.appliedRevision() == 0U &&
        script.requested.empty() && snapshot->policy() == SplitTunnelPolicy{},
        "legacy agent received a live mutation or skipped the reconnect fallback");
    connected = false;
    rules.connectionChanged();
    expect(!rules.reconnectRequired() && rules.error().isEmpty() &&
        offlineAdmissions.size() == 1U && snapshot->policy() == offlineAdmissions.back() &&
        snapshot->policy().routingRulesEnabled,
        "saved legacy draft was not admitted after disconnect");
}

void savedRulesOwnStartupPublication()
{
    QSettings settings;
    settings.clear();
    settings.setValue(QStringLiteral("RoutingRules/enabled"), true);
    settings.setValue(QStringLiteral("RoutingRules/final"), QStringLiteral("direct"));
    settings.sync();
    auto snapshot = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController split(snapshot);
    int legacyAdmissions = 0;
    split.setRuntimePolicyAdmission([&](const SplitTunnelPolicy&) { ++legacyAdmissions; return QString{}; });
    RulesScript script;
    RoutingRulesController rules(&split, [&] { return std::make_unique<ScriptedRulesClient>(script); },
        [] { return true; });
    split.refresh();
    expect(rules.applyPending() && legacyAdmissions == 0 && !snapshot->snapshot().noIntentReleaseAllowed,
        "startup refresh reconciled Off before saved rules could apply");
    waitForPublication(rules);
    expect(script.applied.size() == 1U && script.applied.back().routingRulesEnabled &&
        script.applied.back().routingRules.empty() && script.applied.back().routingFinal == RoutingRuleAction::Direct,
        "saved final action without explicit rules did not apply on startup");
}

void unansweredStartupRulesAreRetriedAndPublishedBeforeConnect()
{
    const auto store = [] {
        QSettings settings;
        settings.clear();
        settings.setValue(QStringLiteral("RoutingRules/enabled"), true);
        settings.setValue(QStringLiteral("RoutingRules/final"), QStringLiteral("direct"));
        settings.sync();
    };
    // The service is busy with its own connection when the app starts.
    for (const bool pressConnect : {false, true}) {
        store();
        auto snapshot = std::make_shared<SplitTunnelSettings>();
        SplitTunnelController split(snapshot);
        QString answer = QStringLiteral("admission");
        int admissions = 0;
        split.setRuntimePolicyAdmission([&](const SplitTunnelPolicy&) { ++admissions; return answer; });
        bool requested = false;
        RoutingRulesController rules(&split, {}, [&] { return requested; });
        expect(admissions == 1 && rules.error() == QStringLiteral("admission") &&
            !snapshot->validationError().empty(), "refused startup rules fixture");
        answer.clear();
        // Pressing Connect records the request before the policy is refreshed,
        // and a request restored at start waits the same way. No tunnel runs.
        requested = true;
        if (pressConnect) {
            rules.retryPublication();
        } else {
            QEventLoop loop;
            QObject::connect(&rules, &RoutingRulesController::changed, &loop, [&] {
                if (rules.error().isEmpty()) loop.quit();
            });
            QTimer::singleShot(5000, &loop, &QEventLoop::quit);
            loop.exec();
        }
        expect(admissions == 2 && rules.error().isEmpty() && rules.appliedRevision() == 1U &&
            snapshot->validationError().empty() && snapshot->policy().routingRulesEnabled,
            "one early refusal kept every later Connect blocked");
        rules.retryPublication();
        expect(admissions == 2, "published rules were sent again");
    }
    // A connection requested before the rules were loaded has no session to
    // change either. The live path says so, and the service is asked directly.
    {
        store();
        auto snapshot = std::make_shared<SplitTunnelSettings>();
        SplitTunnelController split(snapshot);
        int admissions = 0;
        split.setRuntimePolicyAdmission([&](const SplitTunnelPolicy&) { ++admissions; return QString{}; });
        RulesScript script{.capable = false};
        RoutingRulesController rules(&split, [&] { return std::make_unique<ScriptedRulesClient>(script); },
            [] { return true; });
        waitForPublication(rules);
        expect(admissions == 0 && !snapshot->validationError().empty(), "requested connection fixture");
        rules.retryPublication();
        expect(admissions == 1 && rules.error().isEmpty() && !rules.reconnectRequired() &&
            snapshot->validationError().empty() && snapshot->policy().routingRulesEnabled,
            "a requested connection kept its own rules out");
    }
    // An edit made while the service answers the retry is what Connect binds.
    {
        store();
        auto snapshot = std::make_shared<SplitTunnelSettings>();
        SplitTunnelController split(snapshot);
        RoutingRulesController* editor = nullptr;
        int admissions = 0;
        bool unanswered = true;
        split.setRuntimePolicyAdmission([&](const SplitTunnelPolicy&) {
            if (++admissions == 1) return QStringLiteral("admission");
            // The first edit is answered with the retry, the second with the first.
            if (admissions == 2) (void)editor->setFinalAction(QStringLiteral("proxy"));
            if (admissions == 3) (void)editor->addRule(QStringLiteral("block"), QStringLiteral("ads.example"));
            // The application admits these changes to a requested connection.
            unanswered = unanswered && editor->publicationUnanswered();
            return QString{};
        });
        bool requested = false;
        RoutingRulesController rules(&split, {}, [&] { return requested; });
        editor = &rules;
        requested = true;
        rules.retryPublication();
        expect(admissions == 4 && unanswered && !rules.publicationUnanswered() &&
            !rules.applyPending() && rules.error().isEmpty() && snapshot->validationError().empty() &&
            snapshot->policy().routingFinal == RoutingRuleAction::Proxy && snapshot->policy().routingRules.size() == 1U,
            "Connect would bind rules the user had already replaced");
    }
    // A refusal of the rules themselves is shown once, not repeated.
    store();
    auto snapshot = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController split(snapshot);
    int admissions = 0;
    split.setRuntimePolicyAdmission([&](const SplitTunnelPolicy&) {
        ++admissions;
        return QStringLiteral("routing_rule_network_unsupported");
    });
    RoutingRulesController rules(&split, {}, [] { return false; });
    rules.retryPublication();
    expect(admissions == 1 && rules.error() == QStringLiteral("routing_rule_network_unsupported"),
        "an unsupported rule set was retried without an edit");
}

#ifdef _WIN32
void overlaysRulesOnApplicationCapture()
{
    for (const auto& mode : {QStringLiteral("include"), QStringLiteral("exclude")}) {
        QSettings settings;
        settings.clear();
        settings.sync();
        auto snapshot = std::make_shared<SplitTunnelSettings>();
        SplitTunnelController split(snapshot);
        split.setApplicationProtocol(QStringLiteral("wg_adaptive"));
        split.setApplicationRoutingCapabilities({.available = true, .applicationSplitTunnelAvailable = true,
            .applicationSplitTunnelProtocols = std::vector<std::string>{"wg_adaptive"}});
        split.setRuntimePolicyAdmission([](const SplitTunnelPolicy&) { return QString{}; });
        auto* apps = qobject_cast<devour::app::ApplicationSplitDraft*>(split.applicationDraft());
        expect(apps && apps->setMode(mode).isEmpty() &&
            apps->addExecutable(QStringLiteral("C:\\Apps\\browser.exe")).isEmpty() &&
            split.requestApplicationsEnabled(true).isEmpty(), "application capture fixture could not be enabled");
        auto original = snapshot->policy();
        expect(original.applicationsMode != SplitTunnelMode::Off && original.executables.size() == 1U,
            "application selectors were not admitted");
        // An adopted policy can differ from the editor's saved selectors.
        original.executables = {"C:\\Apps\\adopted.exe"};
        snapshot->set(original);

        RulesScript script;
        RoutingRulesController rules(&split, [&] { return std::make_unique<ScriptedRulesClient>(script); },
            [] { return true; });
        rules.setProtocol(QStringLiteral("wireguard"));
        expect(rules.protocolSupported() && !rules.nativeTunnel(),
            "the public WireGuard pin did not resolve to the application's capture path");
        int restarts = 0;
        QObject::connect(&split, &SplitTunnelController::policyUpdated, &rules, [&] { ++restarts; });
        expect(rules.addRule(QStringLiteral("direct"), QStringLiteral("capture.example"), QStringLiteral("tcp")).isEmpty() &&
            rules.setEnabled(true).isEmpty(), "routing rules could not be enabled over application capture");
        waitForPublication(rules);
        expect(script.applied.size() == 1U && script.applied.back().routingRulesEnabled &&
            script.applied.back().routingRules.size() == 1U &&
            script.applied.back().routingRules.front().network == RoutingRuleNetwork::Tcp &&
            script.applied.back().applicationsMode == original.applicationsMode &&
            script.applied.back().executables == original.executables && snapshot->policy() == script.applied.back() &&
            split.applicationsEnabled() && !rules.reconnectRequired(), "routing rules replaced the application selectors");
        expect(rules.setEnabled(false).isEmpty(), "routing rules Off was refused on the capture path");
        waitForPublication(rules);
        expect(script.applied.size() == 2U && script.applied.back() == original && snapshot->policy() == original &&
            split.applicationsEnabled() && !rules.reconnectRequired() && restarts == 0,
            "routing rules Off failed to restore the application-only snapshot live");
    }
}
#endif

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("DevourTests"));
    QCoreApplication::setApplicationName(QStringLiteral("RoutingRulesControllerJournal"));
    QTemporaryDir settings;
    try {
        expect(settings.isValid(), "isolated settings directory was unavailable");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings.path());
        stateAndRows();
        closedPageKeepsRecording();
        restartsFromTheBeginning();
        legacyAndReentrantDisable();
        quickReenableClearsTheSource();
        editingPreservesCompleteRules();
        emptyRulesRoundTripWithoutClearingOnUnsupportedImports();
        quickActionsOverrideOnlyTheSelectedTarget();
        quickActionsRefuseWithoutRoomForAnOverride();
        quickActionsReuseFoldersAndConsiderObservedDestination();
        quickActionsContinueInANewFolderWhenOneIsFull();
        quickActionsTreatUnknownDestinationAsPossibleSingleAddressShadow();
        foldersCollectJournalTargets();
        singleJournalRulesGatherIntoFolders();
        compoundImportsPreserveDevourMarksAndRefuseForeignDocuments();
        publishesLiveAndCoalescesEdits();
        journalRowsKeepTheNameOfTheRuleThatDecided();
        journalRowsAreNotNamedAcrossAPendingReconnect();
        resetLeavesNoRules();
        unansweredStartupRulesAreRetriedAndPublishedBeforeConnect();
        oldAgentNeedsReconnect();
        savedRulesOwnStartupPublication();
#ifdef _WIN32
        overlaysRulesOnApplicationCapture();
#endif
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
