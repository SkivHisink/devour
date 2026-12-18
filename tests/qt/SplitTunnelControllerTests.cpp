#include "app/SplitTunnelController.h"

#include <QCoreApplication>
#include <QDir>
#include <QEvent>
#include <QEventLoop>
#include <QFile>
#include <QHostAddress>
#include <QHostInfo>
#include <QMetaObject>
#include <QPointer>
#include <QSettings>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>

#include <algorithm>
#include <chrono>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace std::chrono_literals;
using devour::app::ApplicationSplitDraft;
using devour::app::InverseSplitDraft;
using devour::app::SplitTunnelController;
using devour::app::SplitTunnelControllerOptions;
using devour::app::SplitTunnelSettings;
using devour::agent::SplitTunnelMode;
using devour::agent::SplitTunnelPolicy;
using devour::agent::SplitTunnelPrefix;

void expect(const bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

void drainCallbacks()
{
    QCoreApplication::sendPostedEvents(nullptr, QEvent::MetaCall);
    QCoreApplication::processEvents();
}

// Same QHostInfo completion shape and queued owner-thread delivery as the
// production lookup. Only its logical clock advances: no socket, DNS server,
// installed settings or real fifteen-second wait is involved.
class LogicalDns final {
public:
    struct Answer {
        QList<QHostAddress> addresses;
        QHostInfo::HostInfoError error{QHostInfo::NoError};
        std::chrono::milliseconds delay{0};
    };
    struct Pending {
        int id;
        QString name;
        QPointer<QObject> context;
        SplitTunnelControllerOptions::LookupCallback callback;
        QHostInfo answer;
        std::chrono::milliseconds due;
        bool aborted{false};
        bool completed{false};
    };

    void answer(const QString& name, Answer result) { answers_[name] = std::move(result); }

    SplitTunnelControllerOptions options(const QString& file)
    {
        return {.settingsFile = file,
            .lookupHost = [this](const QString& name, QObject* context, SplitTunnelControllerOptions::LookupCallback callback) {
                expect(context && context->thread() == QThread::currentThread(), "lookup started outside its owner thread");
                auto found = answers_.find(name);
                const Answer result = found == answers_.end() ? Answer{.error = QHostInfo::HostNotFound} : found->second;
                QHostInfo info;
                info.setHostName(name);
                info.setError(result.error);
                info.setAddresses(result.addresses);
                const auto id = ++lastId_;
                pending_.push_back({id, name, context, std::move(callback), info, now_ + result.delay});
                maximumLive_ = (std::max)(maximumLive_, live());
                return id;
            },
            .abortLookup = [this](const int id) {
                auto& request = byId(id);
                if (!request.completed && !request.aborted) {
                    request.aborted = true;
                    ++aborts_;
                }
            }};
    }

    void advance(const std::chrono::milliseconds elapsed)
    {
        now_ += elapsed;
        std::vector<int> due;
        for (const auto& request : pending_)
            if (!request.aborted && !request.completed && request.due <= now_) due.push_back(request.id);
        for (const auto id : due) deliver(id, false);
    }

    void deliver(const int id, const bool evenIfAborted)
    {
        auto& request = byId(id);
        if (request.completed || (request.aborted && !evenIfAborted)) return;
        request.completed = true;
        if (request.context.isNull()) return;
        const auto callback = request.callback;
        const auto answer = request.answer;
        QMetaObject::invokeMethod(request.context.data(), [callback, answer] { callback(answer); }, Qt::QueuedConnection);
    }

    int live() const
    {
        return static_cast<int>(std::count_if(pending_.begin(), pending_.end(),
            [](const auto& request) { return !request.aborted && !request.completed; }));
    }
    int maximumLive() const { return maximumLive_; }
    int aborts() const { return aborts_; }
    int lastId() const { return lastId_; }
    std::chrono::milliseconds now() const { return now_; }

private:
    Pending& byId(const int id)
    {
        const auto found = std::find_if(pending_.begin(), pending_.end(), [id](const auto& value) { return value.id == id; });
        expect(found != pending_.end(), "controller aborted an unknown inert lookup");
        return *found;
    }
    std::map<QString, Answer> answers_;
    std::vector<Pending> pending_;
    std::chrono::milliseconds now_{0};
    int lastId_{0}, maximumLive_{0}, aborts_{0};
};

QString fixtureSettings(QTemporaryDir& directory, const QStringList& entries, const bool enabled = true)
{
    expect(directory.isValid(), "isolated split settings directory unavailable");
    const auto file = directory.filePath("split-settings.ini");
    QSettings settings(file, QSettings::IniFormat);
    settings.setValue("splitTunnel/enabled", enabled);
    settings.setValue("splitTunnel/entries", entries);
    settings.sync();
    expect(settings.status() == QSettings::NoError, "isolated split settings could not be saved");
    return file;
}

bool contains(const SplitTunnelPolicy& policy, const char* address, const std::uint8_t length = 32U)
{
    const SplitTunnelPrefix wanted{QHostAddress(QString::fromLatin1(address)).toIPv4Address(), length};
    return std::find(policy.prefixes.begin(), policy.prefixes.end(), wanted) != policy.prefixes.end();
}

void numericPolicyPrecedesFifteenSecondDnsAndSignalsReadySnapshots()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {"8.8.8.0/24", "bank.example"});
    LogicalDns dns;
    dns.answer("bank.example", {{QHostAddress("1.1.1.1")}, QHostInfo::NoError, 15s});
    dns.answer("www.bank.example", {{QHostAddress("9.9.9.9")}, QHostInfo::NoError, 15s});
    const auto shared = std::make_shared<SplitTunnelSettings>();
    const auto started = std::chrono::steady_clock::now();
    SplitTunnelController controller(shared, dns.options(file));
    const auto firstConnectSnapshot = shared->policy();
    expect(controller.enabled() && controller.resolving() && controller.addressCount() == 1 &&
        firstConnectSnapshot.mode == SplitTunnelMode::Exclude && firstConnectSnapshot.prefixes.size() == 1U &&
        contains(firstConnectSnapshot, "8.8.8.0", 24U),
        "cached-profile auto-connect could observe an empty policy while numeric CIDR was already ready");
    std::vector<SplitTunnelPolicy> updates;
    QObject::connect(&controller, &SplitTunnelController::policyUpdated, &controller,
        [&] { updates.push_back(shared->policy()); });
    bool uiTurn = false;
    QTimer::singleShot(0, &controller, [&] { uiTurn = true; });
    dns.advance(14999ms);
    drainCallbacks();
    expect(uiTurn && updates.empty() && controller.resolving() && shared->policy() == firstConnectSnapshot,
        "slow DNS blocked the UI turn or changed the already published numeric policy");
    dns.advance(1ms);
    drainCallbacks();
    const auto ready = shared->policy();
    expect(dns.now() == 15s && !controller.resolving() && controller.unresolved().isEmpty() &&
        updates.empty() && ready == firstConnectSnapshot && ready.prefixes.size() == 1U &&
        contains(ready, "8.8.8.0", 24U) && ready.domains == std::vector<std::string>{"bank.example"} &&
        !contains(ready, "1.1.1.1") && !contains(ready, "9.9.9.9") &&
        devour::agent::isValidSplitTunnelPolicy(ready) &&
        std::chrono::steady_clock::now() - started < 2s,
        "UI DNS results replaced suffix authority or delayed canonical admission");
}

void partialDnsFailuresRetainOnlyTheFailedHostnameCache()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {"bank.example"});
    LogicalDns dns;
    dns.answer("bank.example", {{QHostAddress("1.1.1.1")}});
    dns.answer("www.bank.example", {{QHostAddress("9.9.9.9")}});
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    int updates = 0;
    QObject::connect(&controller, &SplitTunnelController::policyUpdated, &controller, [&] { ++updates; });
    dns.advance(0ms);
    drainCallbacks();
    const auto suffix = shared->policy();
    expect(updates == 0 && suffix.domains == std::vector<std::string>{"bank.example"} && suffix.prefixes.empty(),
        "independent UI DNS results became bypass authority");

    dns.answer("bank.example", {.error = QHostInfo::HostNotFound});
    dns.answer("www.bank.example", {{QHostAddress("8.8.4.4")}});
    controller.refresh();
    expect(updates == 0 && shared->policy() == suffix,
        "refresh discarded usable per-host addresses before DNS completed");
    dns.advance(0ms);
    drainCallbacks();
    expect(updates == 0 && shared->policy() == suffix && controller.unresolved() == QStringList{"bank.example"},
        "one failed hostname discarded its cache or prevented the successful sibling hostname from updating");

    dns.answer("bank.example", {{QHostAddress("6.6.6.6")}});
    dns.answer("www.bank.example", {.error = QHostInfo::UnknownError});
    controller.refresh();
    dns.advance(0ms);
    drainCallbacks();
    expect(updates == 0 && shared->policy() == suffix, "UI apex replacement changed suffix authority");

    dns.answer("bank.example", {{QHostAddress("10.0.0.1"), QHostAddress("::1")}});
    dns.answer("www.bank.example", {{QHostAddress("8.8.4.4"), QHostAddress("8.8.4.4")}});
    controller.refresh();
    dns.advance(0ms);
    drainCallbacks();
    expect(updates == 0 && shared->policy() == suffix &&
        !contains(shared->policy(), "10.0.0.1") && controller.unresolved() == QStringList{"bank.example"},
        "nonpublic-only DNS widened policy, discarded its usable cache or signaled an unchanged canonical policy");
}

void repeatedRefreshAbortsBoundedLookupsAndRejectsStaleGeneration()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {"8.8.8.0/24", "bank.example"});
    LogicalDns dns;
    dns.answer("bank.example", {{QHostAddress("1.1.1.1")}, QHostInfo::NoError, 15s});
    dns.answer("www.bank.example", {{QHostAddress("9.9.9.9")}, QHostInfo::NoError, 15s});
    const auto shared = std::make_shared<SplitTunnelSettings>();
    {
        SplitTunnelController controller(shared, dns.options(file));
        const auto numeric = shared->policy();
        int updates = 0;
        QObject::connect(&controller, &SplitTunnelController::policyUpdated, &controller, [&] { ++updates; });
        for (int i = 0; i < 20; ++i) controller.refresh();
        expect(dns.live() == 2 && dns.maximumLive() == 2 && dns.aborts() == 40 && controller.resolving(),
            "network/wake/before-connect refresh accumulated unbounded concurrent DNS lookups");
        dns.deliver(1, true);
        drainCallbacks();
        expect(updates == 0 && shared->policy() == numeric && controller.resolving(),
            "late aborted lookup from an older network generation changed policy or the current pending count");
        const auto latestApex = dns.lastId() - 1;
        const auto latestWww = dns.lastId();
        controller.removeEntry(1);
        auto withoutDomain = numeric; withoutDomain.domains.clear();
        expect(!controller.resolving() && dns.live() == 0 && shared->policy() == withoutDomain,
            "removing a domain retained pending queries or removed an unrelated numeric rule");
        dns.deliver(latestApex, true);
        dns.deliver(latestWww, true);
        drainCallbacks();
        expect(updates == 1 && shared->policy() == withoutDomain && !controller.resolving(),
            "late DNS completion restored a removed domain rule");
        expect(controller.addEntry("bank.example").isEmpty(), "removed domain could not be added again");
        expect(dns.live() == 2, "re-added domain did not start its bounded asynchronous lookup pair");
    }
    expect(dns.live() == 0 && dns.aborts() == 44, "controller destruction left outstanding owned lookups");
    dns.deliver(dns.lastId(), true);
    drainCallbacks();
}

void resetAndDisablePublishOnlyActualPolicyChanges()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {"8.8.8.0/24", "bank.example", "www.bank.example"});
    LogicalDns dns;
    dns.answer("bank.example", {{QHostAddress("8.8.8.8")}, QHostInfo::NoError, 15s});
    dns.answer("www.bank.example", {{QHostAddress("1.1.1.1")}, QHostInfo::NoError, 15s});
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    expect(dns.live() == 2, "explicit www entry duplicated the apex's automatic www lookup");
    int updates = 0;
    QObject::connect(&controller, &SplitTunnelController::policyUpdated, &controller, [&] { ++updates; });
    expect(controller.addEntry("4.4.4.0/24").isEmpty() && updates == 1 && controller.resolving() &&
        contains(shared->policy(), "4.4.4.0", 24U) && contains(shared->policy(), "8.8.8.0", 24U),
        "a new numeric rule waited for the outstanding domain lookup pair");
    controller.setEnabled(false);
    controller.setEnabled(false);
    expect(updates == 2 && shared->policy().mode == SplitTunnelMode::Off, "disable repeated an unchanged policy notification");
    controller.setEnabled(true);
    expect(updates == 3 && contains(shared->policy(), "8.8.8.0", 24U), "enable failed to publish its ready numeric snapshot");
    controller.reset();
    expect(updates == 4 && !controller.enabled() && controller.entries().isEmpty() && !controller.resolving() &&
        dns.live() == 0 && shared->policy().mode == SplitTunnelMode::Off && controller.addressCount() == 0,
        "reset left numeric rules, cached addresses, or outstanding DNS policy work");
    for (int id = 1; id <= dns.lastId(); ++id) dns.deliver(id, true);
    drainCallbacks();
    expect(updates == 4 && shared->policy().prefixes.empty() && !controller.resolving(),
        "reset policy was revived by late completion");
}

void resetListenerSeesCompleteSnapshotAndRejectsCompetingEdit(const bool includeActivePolicy)
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {"8.8.8.0/24"});
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    auto* applicationDraft = qobject_cast<ApplicationSplitDraft*>(controller.applicationDraft());
    auto* inverseDraft = qobject_cast<InverseSplitDraft*>(controller.inverseDraft());
    expect(applicationDraft && inverseDraft, "controller did not expose both owned draft models");
    if (!applicationDraft->editable() || !inverseDraft->editable()) return;
    expect(applicationDraft->addExecutable("C:\\old.exe").isEmpty() &&
        applicationDraft->setMode("include").isEmpty() && inverseDraft->addEntry("old.test").isEmpty(),
        "reentrant reset fixture could not save both draft models");
    const auto activeBefore = shared->policy();
    const auto sitesBefore = controller.entries();
    int policyUpdates = 0;
    QObject::connect(&controller, &SplitTunnelController::policyUpdated, &controller, [&] { ++policyUpdates; });
    int applicationChanges = 0;
    bool bothDraftsWereEmpty = false;
    bool activeStateWasComplete = false;
    QString addResult;
    QObject::connect(applicationDraft, &ApplicationSplitDraft::changed, &controller, [&] {
        ++applicationChanges;
        bothDraftsWereEmpty = applicationDraft->entries().isEmpty() && applicationDraft->mode() == "exclude" &&
            !applicationDraft->invalidStoredDraft() && inverseDraft->entries().isEmpty() &&
            !inverseDraft->invalidStoredDraft();
        activeStateWasComplete = includeActivePolicy ?
            (!controller.enabled() && controller.entries().isEmpty() && !controller.resolving() &&
                controller.addressCount() == 0 && shared->policy().mode == SplitTunnelMode::Off &&
                shared->policy().prefixes.empty()) :
            (controller.enabled() && controller.entries() == sitesBefore && shared->policy() == activeBefore);
        // Reset publication is part of the transaction; competing edits wait
        // until the complete reset has returned to its caller.
        addResult = inverseDraft->addEntry("new.test");
    }, Qt::DirectConnection);

    const bool success = includeActivePolicy ? controller.reset() : controller.clearDrafts();
    expect(success && applicationChanges == 1 && bothDraftsWereEmpty && activeStateWasComplete,
        "reset notified a draft listener before both drafts and the active policy reached their final state");
    expect(addResult == "busy" && inverseDraft->entries().isEmpty() &&
        applicationDraft->entries().isEmpty() && applicationDraft->mode() == "exclude" &&
        !applicationDraft->routingAvailable() && !inverseDraft->routingAvailable(),
        "reset allowed a competing draft edit or retained an old draft entry");
    expect(policyUpdates == (includeActivePolicy ? 1 : 0) && dns.lastId() == 0,
        "inactive draft reset or reentrant edit unexpectedly started policy or DNS work");
    expect(inverseDraft->addEntry("new.test").isEmpty(), "completed reset did not release the mutation gate");

    LogicalDns reloadedDns;
    const auto reloadedShared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController reloaded(reloadedShared, reloadedDns.options(file));
    auto* reloadedApplication = qobject_cast<ApplicationSplitDraft*>(reloaded.applicationDraft());
    auto* reloadedInverse = qobject_cast<InverseSplitDraft*>(reloaded.inverseDraft());
    expect(reloadedApplication && reloadedInverse && !reloadedApplication->invalidStoredDraft() &&
        !reloadedInverse->invalidStoredDraft() && reloadedApplication->entries().isEmpty() &&
        reloadedApplication->mode() == "exclude" && reloadedInverse->entries() == QStringList{"new.test"} &&
        reloadedInverse->entries() == inverseDraft->entries(),
        "reloading after a reentrant reset resurrected an old entry or disagreed with in-memory drafts");
    expect(reloaded.enabled() == controller.enabled() && reloaded.entries() == controller.entries() &&
        reloadedShared->policy() == shared->policy() && reloadedDns.lastId() == 0,
        "reloading after a draft listener edit changed the committed active policy");
}

void clearingDraftsRejectsSynchronousEditsWithoutChangingActivePolicy()
{
    resetListenerSeesCompleteSnapshotAndRejectsCompetingEdit(false);
}

void fullResetRejectsSynchronousDraftEditsUntilPublicationCompletes()
{
    resetListenerSeesCompleteSnapshotAndRejectsCompetingEdit(true);
}

void localAndWideNetworksBypassButUnroutableRangesDoNot()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {});
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    for (const char* accepted : {"192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "64.0.0.0/2", "100.64.0.0/10"}) {
        expect(controller.addEntry(accepted).isEmpty(), "a local or wide network was refused");
    }
    for (const char* refused : {"127.0.0.1", "127.0.0.0/8", "0.0.0.0/8", "169.254.1.0/24", "224.0.0.0/4", "255.255.255.255"}) {
        expect(controller.addEntry(refused) == QStringLiteral("private"), "an unroutable range was accepted");
    }
    controller.setEnabled(true);
    // 64.0.0.0/2 swallows 100.64.0.0/10; the policy stays valid (no overlaps).
    expect(isValidSplitTunnelPolicy(shared->policy()) && shared->policy().prefixes.size() == 4U &&
        contains(shared->policy(), "64.0.0.0", 2U) && contains(shared->policy(), "192.168.0.0", 16U),
        "local networks did not reach the agent policy");
}

void inversePublishesDualStackAndDomainsWithoutSystemDns()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {});
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    auto* inverse = qobject_cast<InverseSplitDraft*>(controller.inverseDraft());
    expect(inverse && inverse->addEntry("https://EXAMPLE.com/path").isEmpty() &&
        inverse->addEntry("www.example.com").isEmpty() && inverse->addEntry("8.8.8.9/24").isEmpty() &&
        inverse->addEntry("8.8.8.8").isEmpty() && inverse->addEntry("2001:db8::1/32").isEmpty() &&
        inverse->addEntry("2001:db8:1::/48").isEmpty(), "could not save canonical inverse fixture");
    expect(controller.requestExclusionsEnabled(false).isEmpty() &&
        controller.requestInverseEnabled(true).isEmpty(), "inverse mode could not be enabled");
    const auto policy = shared->policy();
    expect(controller.inverseEnabled() && !controller.enabled() &&
        policy.mode == SplitTunnelMode::Include && policy.domains == std::vector<std::string>{"example.com"} &&
        policy.prefixes == std::vector<SplitTunnelPrefix>{{0x08080800U, 24U}} &&
        policy.ipv6Prefixes.size() == 1U && policy.ipv6Prefixes.front().length == 32U &&
        policy.ipv6Prefixes.front().address[0] == 0x20U && policy.ipv6Prefixes.front().address[3] == 0xb8U &&
        devour::agent::isValidSplitTunnelPolicy(policy), "inverse policy did not collapse canonical selectors");
    controller.refresh();
    expect(dns.lastId() == 0 && !controller.resolving(), "inverse refresh used the system DNS resolver");
    LogicalDns reloadedDns;
    const auto reloadedShared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController reloaded(reloadedShared, reloadedDns.options(file));
    expect(reloaded.inverseEnabled() && reloadedShared->policy() == policy && reloadedDns.lastId() == 0,
        "saved inverse policy was not restored without system DNS");
}

void inverseAndExclusionsRejectConflictsWithoutChangingEitherPolicy()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {"8.8.8.8"});
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    const auto exclusions = shared->policy();
    expect(controller.requestInverseEnabled(true) == "conflict" && !controller.inverseEnabled() &&
        controller.enabled() && shared->policy() == exclusions, "inverse silently replaced exclusions");
    expect(controller.requestExclusionsEnabled(false).isEmpty() &&
        controller.requestInverseEnabled(true).isEmpty(), "empty inverse policy could not be enabled");
    const auto inverse = shared->policy();
    expect(inverse.mode == SplitTunnelMode::Include && inverse.prefixes.empty() && inverse.domains.empty(),
        "empty inverse policy silently became Off");
    expect(controller.requestExclusionsEnabled(true) == "conflict" && controller.inverseEnabled() &&
        !controller.enabled() && shared->policy() == inverse, "exclusions silently replaced inverse mode");
}

void inverseCapabilityRejectionPreservesModeAndActiveList()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {});
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    auto* inverse = qobject_cast<InverseSplitDraft*>(controller.inverseDraft());
    expect(inverse->addEntry("example.com").isEmpty() && controller.requestExclusionsEnabled(false).isEmpty(),
        "could not prepare admission fixture");
    bool reject = true;
    std::vector<SplitTunnelPolicy> admitted;
    controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) {
        if (reject && policy.mode == SplitTunnelMode::Include) return QStringLiteral("capability");
        admitted.push_back(policy);
        return QString{};
    });
    expect(controller.requestInverseEnabled(true) == "capability" && !controller.inverseEnabled() &&
        shared->policy().mode == SplitTunnelMode::Off, "old agent capability rejection still enabled inverse mode");
    reject = false;
    expect(controller.requestInverseEnabled(true).isEmpty(), "capable agent could not admit inverse mode");
    const auto before = shared->policy();
    reject = true;
    expect(inverse->addEntry("other.example") == "capability" && inverse->entries() == QStringList{"example.com"} &&
        shared->policy() == before, "rejected live list edit changed the saved or published policy");
    LogicalDns reloadedDns;
    const auto reloadedShared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController reloaded(reloadedShared, reloadedDns.options(file));
    expect(reloaded.inverseEnabled() && reloadedShared->policy() == before,
        "rejected edit was stored and resurfaced after restart");
    reloaded.setPolicyAdmission([](const SplitTunnelPolicy&) { return QStringLiteral("capability"); });
    expect(reloadedShared->validationError() == "capability", "startup admission rejection did not block connection");
    reloaded.refresh();
    expect(reloadedShared->validationError() == "capability", "periodic refresh erased unacknowledged startup rejection");
}

void activeInverseListSurvivesInactiveDraftResetAndFullResetReleasesIt()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {});
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    auto* inverse = qobject_cast<InverseSplitDraft*>(controller.inverseDraft());
    auto* applications = qobject_cast<ApplicationSplitDraft*>(controller.applicationDraft());
    expect(inverse->addEntry("example.com").isEmpty() && applications->addExecutable("C:\\App\\test.exe").isEmpty() &&
        controller.requestExclusionsEnabled(false).isEmpty() && controller.requestInverseEnabled(true).isEmpty(),
        "could not prepare active inverse reset fixture");
    const auto before = shared->policy();
    expect(controller.clearDrafts() && controller.inverseEnabled() && inverse->entries() == QStringList{"example.com"} &&
        applications->entries().isEmpty() && shared->policy() == before,
        "resetting inactive app preferences erased an active inverse policy");
    bool released = false;
    controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) {
        if (policy.mode == SplitTunnelMode::Off) released = true;
        return QString{};
    });
    expect(controller.reset() && released && !controller.inverseEnabled() && inverse->entries().isEmpty() &&
        shared->policy().mode == SplitTunnelMode::Off, "full reset did not release the admitted inverse policy");
}

void corruptSavedInversePolicyRefusesConnectionInsteadOfFallingBack()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {});
    {
        QSettings settings(file, QSettings::IniFormat);
        settings.setValue("splitTunnel/enabled", false);
        settings.setValue("splitTunnel/inverseEnabledV1", true);
        settings.setValue("splitTunnel/inverseDraftV1", "[99,[]]");
        settings.sync();
    }
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    expect(controller.inverseEnabled() && controller.policyError() == "corrupt" &&
        shared->policy().mode == SplitTunnelMode::Include && shared->validationError() == "corrupt" && dns.lastId() == 0,
        "corrupt active inverse settings silently became direct or full-tunnel policy");
    expect(controller.requestInverseEnabled(true) == "corrupt", "corrupt policy could be re-enabled");
    expect(controller.requestInverseEnabled(false).isEmpty() && shared->validationError().empty(),
        "explicitly disabling corrupt policy did not recover admission");
}

void failedInverseAdmissionCanBeExplicitlyReleasedWithoutEnabledPreference()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {});
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    expect(controller.requestExclusionsEnabled(false).isEmpty(), "could not prepare failed admission fixture");
    int releases = 0;
    controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) {
        if (policy.mode == SplitTunnelMode::Include) return QStringLiteral("admission");
        ++releases;
        return QString{};
    });
    const int before = releases;
    expect(controller.requestInverseEnabled(true) == "admission" && !controller.inverseEnabled() &&
        shared->validationError() == "admission" && controller.inverseRecoveryNeeded(),
        "failed native admission still saved the enabled preference");
    expect(controller.requestInverseEnabled(false).isEmpty() && releases == before + 1,
        "explicit inverse disable did not reach service after failed admission");
    expect(controller.requestInverseEnabled(true) == "admission" && controller.reset() && releases == before + 2,
        "full reset did not release a possibly retained inverse service guard");
}

void pendingInverseIntentRecoversCrashBeforeEnabledPreferenceWasSaved()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {});
    {
        QSettings settings(file, QSettings::IniFormat);
        settings.setValue("splitTunnel/enabled", false);
        settings.setValue("splitTunnel/inverseEnabledV1", false);
        settings.setValue("splitTunnel/inversePendingV1", true);
        settings.setValue("splitTunnel/inverseDraftV1", "[1,[\"example.com\"]]");
        settings.sync();
    }
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    expect(controller.inverseEnabled() && shared->policy().mode == SplitTunnelMode::Include &&
        shared->policy().domains == std::vector<std::string>{"example.com"} &&
        shared->validationError() == "admission", "pending enable intent was lost or treated as startup Off");
    int calls = 0;
    controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) {
        ++calls;
        expect(policy.mode == SplitTunnelMode::Include, "startup silently released retained service Include");
        return QString{};
    });
    QSettings saved(file, QSettings::IniFormat);
    expect(calls == 1 && shared->validationError().empty() &&
        saved.value("splitTunnel/inverseEnabledV1").toBool() &&
        !saved.value("splitTunnel/inversePendingV1").toBool(), "pending admission did not finish durable enabled preference");

    QTemporaryDir offDirectory;
    const auto offFile = fixtureSettings(offDirectory, {});
    const auto offShared = std::make_shared<SplitTunnelSettings>();
    LogicalDns offDns;
    SplitTunnelController off(offShared, offDns.options(offFile));
    off.setPolicyAdmission([&](const SplitTunnelPolicy&) { ++calls; return QString{}; });
    expect(calls == 1, "startup without inverse intent implicitly admitted Off or Exclude");
}

void startupWithoutSplitIntentExplicitlyReleasesRetainedPolicy()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {}, false);
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    SplitTunnelPolicy retained;
    retained.mode = SplitTunnelMode::Include;
    retained.applicationsMode = SplitTunnelMode::Include;
    retained.executables = {"C:\\Apps\\retained.exe"};
    int calls = 0;
    controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) {
        ++calls;
        expect(policy == SplitTunnelPolicy{}, "no-intent startup changed retained policy to anything except explicit Off");
        retained = policy;
        return QString{};
    });
    expect(calls == 1 && retained.mode == SplitTunnelMode::Off && shared->validationError().empty(),
        "reset or lost local split settings left service Include retained and every connect rejected");
    controller.refresh();
    controller.refresh();
    expect(calls == 1, "successful no-intent reconciliation was needlessly replayed by refresh");
}

void savedEnabledModesAdmitBeforeTheFirstConnectionSnapshot()
{
    // Match the external writer's REG_SZ booleans and JSON settings rather
    // than enabling a mode in this process, which already admits it live.
    for (const auto mode : {"apps-exclude", "apps-include", "sites-exclude", "sites-include"}) {
        QTemporaryDir directory;
        const auto file = fixtureSettings(directory, {}, false);
        {
            QSettings settings(file, QSettings::IniFormat);
            for (const auto key : {"enabled", "inverseEnabledV1", "inversePendingV1",
                     "applicationsEnabledV1", "applicationsPendingV1"})
                settings.setValue(QStringLiteral("splitTunnel/") + QString::fromLatin1(key), QStringLiteral("false"));
            const QString direction = QString::fromLatin1(mode);
            if (direction.startsWith(QStringLiteral("apps-"))) {
                settings.setValue("splitTunnel/applicationsEnabledV1", QStringLiteral("true"));
                settings.setValue("splitTunnel/applicationDraftV1", QStringLiteral(
                    "{\"version\":1,\"mode\":\"%1\",\"entries\":[\"C:\\\\Apps\\\\curl-split.exe\"]}")
                    .arg(direction.endsWith(QStringLiteral("include")) ? QStringLiteral("include") : QStringLiteral("exclude")));
            } else if (direction.endsWith(QStringLiteral("include"))) {
                settings.setValue("splitTunnel/inverseEnabledV1", QStringLiteral("true"));
                settings.setValue("splitTunnel/inverseDraftV1", QStringLiteral("[1,[\"api.ipify.org\"]]"));
            } else {
                settings.setValue("splitTunnel/enabled", QStringLiteral("true"));
                settings.setValue("splitTunnel/entries", QStringList{QStringLiteral("8.8.8.8")});
            }
            settings.sync();
        }
        LogicalDns dns;
        const auto shared = std::make_shared<SplitTunnelSettings>();
        SplitTunnelController controller(shared, dns.options(file));
        std::vector<SplitTunnelPolicy> admissions;
        controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) {
            admissions.push_back(policy);
            return QString{};
        });
        expect(admissions.size() == 1 && admissions.front() == shared->policy() &&
            admissions.front().mode != SplitTunnelMode::Off && shared->validationError().empty(),
            "saved enabled split intent did not send startup policy admission before first Connect");
        controller.refresh();
        expect(admissions.size() == 1, "unchanged admitted startup policy was sent again by refresh");
    }
}

void unreachableStartupReleaseGatesConnectionAndRetriesWhenReachable()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {}, false);
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    bool reachable = false;
    int calls = 0;
    controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) {
        ++calls;
        expect(policy == SplitTunnelPolicy{}, "startup recovery tried a non-Off policy");
        return reachable ? QString{} : QStringLiteral("admission");
    });
    expect(calls == 1 && shared->validationError() == "admission", "unacknowledged retained-policy release did not gate connect");
    reachable = true;
    controller.refresh();
    expect(calls == 2 && shared->validationError().empty() && controller.policyError().isEmpty(),
        "agent becoming reachable did not reconcile retained policy and clear the connect gate");
    controller.refresh();
    expect(calls == 2, "acknowledged Off kept retrying after recovery");
}

void enabledEmptyExclusionsNeverAuthorizeRetainedPolicyRelease()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {}, true);
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    int calls = 0;
    controller.setPolicyAdmission([&](const SplitTunnelPolicy&) { ++calls; return QString{}; });
    controller.refresh();
    expect(controller.enabled() && shared->policy().mode == SplitTunnelMode::Off && calls == 0,
        "an empty resolved policy was mistaken for absence of enabled user intent");
}

void unreachableStartupReleaseRetriesAutomaticallyUntilAcknowledged()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {}, false);
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    int calls = 0;
    QEventLoop loop;
    QTimer watchdog;
    watchdog.setSingleShot(true);
    QObject::connect(&watchdog, &QTimer::timeout, &loop, &QEventLoop::quit);
    controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) {
        expect(policy == SplitTunnelPolicy{}, "reachability timer replaced no-intent recovery with another policy");
        if (++calls == 1) return QStringLiteral("admission");
        loop.quit();
        return QString{};
    });
    watchdog.start(5000);
    loop.exec();
    expect(calls == 2 && shared->validationError().empty(),
        "failed startup reconciliation was never retried after the service became reachable");
    controller.refresh();
    expect(calls == 2, "successful automatic reconciliation kept the retry loop active");
}

void intentEligibilitySnapshotProtectsEveryEnabledAndPendingPreference()
{
    const auto unowned = std::make_shared<SplitTunnelSettings>();
    expect(!unowned->snapshot().noIntentReleaseAllowed,
        "a default shared snapshot granted permission before preferences were loaded");
    unowned->set({});
    expect(!unowned->snapshot().noIntentReleaseAllowed,
        "a caller publishing Off without preference knowledge granted release permission");
    const std::vector<const char*> flags{
        "splitTunnel/enabled", "splitTunnel/inverseEnabledV1", "splitTunnel/applicationsEnabledV1",
        "splitTunnel/inversePendingV1", "splitTunnel/applicationsPendingV1"};
    for (const auto* flag : flags) {
        QTemporaryDir directory;
        const auto file = fixtureSettings(directory, {}, false);
        {
            QSettings settings(file, QSettings::IniFormat);
            settings.setValue(flag, true);
            settings.sync();
        }
        LogicalDns dns;
        const auto shared = std::make_shared<SplitTunnelSettings>();
        SplitTunnelController controller(shared, dns.options(file));
        expect(!shared->snapshot().noIntentReleaseAllowed,
            "an enabled or pending split preference granted permission to release the retained service policy");
    }
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {}, false);
    LogicalDns dns;
    SplitTunnelController controller(unowned, dns.options(file));
    const auto snapshot = unowned->snapshot();
    expect(snapshot.noIntentReleaseAllowed && snapshot.policy == SplitTunnelPolicy{} && snapshot.validationError.empty(),
        "no-intent eligibility was not published with the canonical policy and validation state");
}

void pendingEnableWithdrawsReleasePermissionBeforeNestedAdmission()
{
    for (const bool applications : {false, true}) {
        QTemporaryDir directory;
        const auto file = fixtureSettings(directory, {}, false);
        LogicalDns dns;
        const auto shared = std::make_shared<SplitTunnelSettings>();
        SplitTunnelController controller(shared, dns.options(file));
        controller.setApplicationProtocol("xray");
        auto* apps = qobject_cast<ApplicationSplitDraft*>(controller.applicationDraft());
        expect(apps->setMode("include").isEmpty() && apps->addExecutable("C:\\Apps\\pending.exe").isEmpty(),
            "could not prepare pending application intent fixture");
        bool sawPending = false;
        controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) {
            if (policy.mode == SplitTunnelMode::Off) return QString{};
            QSettings saved(file, QSettings::IniFormat);
            sawPending = saved.value(applications ? "splitTunnel/applicationsPendingV1" : "splitTunnel/inversePendingV1").toBool();
            expect(sawPending && !shared->snapshot().noIntentReleaseAllowed,
                "admission observed stale release permission after durable enable intent was recorded");
            return QStringLiteral("admission");
        });
        expect((applications ? controller.requestApplicationsEnabled(true) : controller.requestInverseEnabled(true)) == "admission" &&
            sawPending && !shared->snapshot().noIntentReleaseAllowed,
            "failed admission erased pending intent or restored automatic Off permission");
        controller.refresh();
        expect(!shared->snapshot().noIntentReleaseAllowed && shared->validationError() == "admission",
            "refresh silently released a crash-pending policy");
    }
}

void enablingExclusionsAfterFailedStartupReconcilesSelectedPolicy()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {"8.8.8.8"}, false);
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    bool reachable = false;
    SplitTunnelPolicy retained;
    retained.mode = SplitTunnelMode::Include;
    retained.applicationsMode = SplitTunnelMode::Include;
    retained.executables = {"C:\\Apps\\retained.exe"};
    int releaseCalls = 0;
    controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) {
        if (!reachable) return QStringLiteral("admission");
        if (policy.mode == SplitTunnelMode::Off) {
            expect(!controller.enabled() && shared->snapshot().noIntentReleaseAllowed,
                "startup guard release was attempted after exclusions were enabled");
            ++releaseCalls;
            retained = policy;
            return QString{};
        }
        return retained.mode == SplitTunnelMode::Off ? QString{} : QStringLiteral("admission");
    });
    expect(shared->validationError() == "admission", "fixture startup failure did not gate connect");
    expect(controller.requestExclusionsEnabled(true) == "admission" && !controller.enabled() &&
        shared->snapshot().noIntentReleaseAllowed && retained.mode == SplitTunnelMode::Include,
        "failed startup guard release changed the enabled flag or retained protection");
    {
        QSettings saved(file, QSettings::IniFormat);
        expect(!saved.value("splitTunnel/enabled").toBool(), "failed guard release persisted enabled exclusions");
    }
    reachable = true;
    expect(controller.requestExclusionsEnabled(true).isEmpty() && shared->validationError().empty() &&
        retained.mode == SplitTunnelMode::Off && releaseCalls == 1 && controller.enabled() &&
        shared->policy().mode == SplitTunnelMode::Exclude && contains(shared->policy(), "8.8.8.8") &&
        !shared->snapshot().noIntentReleaseAllowed,
        "enabling exclusions did not acknowledge startup Off before publishing the selected routes");
    controller.refresh();
    expect(releaseCalls == 1 && controller.enabled() && shared->policy().mode == SplitTunnelMode::Exclude,
        "enabled exclusions caused another automatic Off after successful startup reconciliation");
}

void applicationActivationComposesWithSitesAndRejectsOppositeModes()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {}, false);
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    auto* apps = qobject_cast<ApplicationSplitDraft*>(controller.applicationDraft());
    auto* sites = qobject_cast<InverseSplitDraft*>(controller.inverseDraft());
    expect(apps->addExecutable("C:\\Apps\\browser.exe").isEmpty(), "could not prepare application list");
    expect(shared->policy().mode == SplitTunnelMode::Off && !controller.applicationsEnabled(),
        "old saved draft activated without explicit user action");
    expect(controller.requestApplicationsEnabled(true) == "protocol", "automatic or unknown protocol admitted applications");
    for (const auto* protocol : {"wireguard", "amneziawg", "hysteria2", "openvpn"}) {
        controller.setApplicationProtocol(QString::fromLatin1(protocol));
        expect(!controller.applicationRoutingAvailable() && controller.requestApplicationsEnabled(true) == "protocol",
            "unsupported protocol admitted application policy");
    }
    controller.setApplicationProtocol("wireguard");
    controller.setApplicationRoutingCapabilities({.available = true, .applicationSplitTunnelAvailable = true});
    expect(!controller.applicationRoutingAvailable(), "legacy capability granted WireGuard application routing");
    controller.setApplicationRoutingCapabilities({.available = true, .applicationSplitTunnelAvailable = true,
        .applicationSplitTunnelProtocols = std::vector<std::string>{"wg_adaptive", "xray_client"}});
    expect(controller.applicationRoutingAvailable() && controller.applicationProtocol() == "wg_adaptive",
        "WireGuard application capability did not enable its public route pin");
    controller.setApplicationProtocol("amneziawg");
    expect(!controller.applicationRoutingAvailable(), "WireGuard application grant leaked to AmneziaWG");
    controller.setApplicationProtocol("xray");
    expect(controller.applicationRoutingAvailable(), "public Xray route pin was not mapped to its canonical engine");
    std::vector<SplitTunnelPolicy> admitted;
    controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) { admitted.push_back(policy); return QString{}; });
    expect(apps->setMode("include").isEmpty() && sites->addEntry("example.com").isEmpty() &&
        controller.requestInverseEnabled(true).isEmpty() && controller.requestApplicationsEnabled(true).isEmpty(),
        "could not activate combined include policy");
    expect(shared->policy().mode == SplitTunnelMode::Include && shared->policy().applicationsMode == SplitTunnelMode::Include &&
        shared->policy().domains == std::vector<std::string>{"example.com"} &&
        shared->policy().executables == std::vector<std::string>{"C:\\Apps\\browser.exe"} && dns.lastId() == 0,
        "inverse sites OR applications lost selectors or used ordinary DNS");
    const auto before = shared->policy();
    expect(controller.requestExclusionsEnabled(true) == "conflict" && apps->setMode("exclude") == "conflict" &&
        shared->policy() == before, "opposite direction silently replaced active policy");
    expect(controller.clearDrafts() && apps->entries().size() == 1 && sites->entries().size() == 1 &&
        shared->policy() == before, "ordinary settings reset erased active application protection");
    expect(controller.requestInverseEnabled(false).isEmpty() && controller.applicationsEnabled() &&
        shared->policy().domains.empty() && shared->policy().applicationsMode == SplitTunnelMode::Include,
        "disabling site include also released selected applications");
    expect(apps->clear().isEmpty() && apps->mode() == "include" && shared->policy().mode == SplitTunnelMode::Include &&
        shared->policy().executables.empty(), "clearing active applications changed include direction");
    expect(controller.requestApplicationsEnabled(false).isEmpty() && shared->policy().mode == SplitTunnelMode::Off &&
        !admitted.empty() && admitted.back().mode == SplitTunnelMode::Off, "explicit app disable did not reach service");
    expect(apps->setMode("exclude").isEmpty() && controller.requestApplicationsEnabled(true).isEmpty() &&
        shared->policy().mode == SplitTunnelMode::Exclude && shared->policy().applicationsMode == SplitTunnelMode::Exclude,
        "empty app bypass policy did not retain full protected direction");
    expect(controller.reset() && !controller.applicationsEnabled() && admitted.back().mode == SplitTunnelMode::Off,
        "full reset did not explicitly release application policy");
}

void applicationExclusionsAdmitResolvedSiteUpdatesBeforePublishing()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {"bank.example"}, true);
    LogicalDns dns;
    dns.answer("bank.example", {{QHostAddress("8.8.8.8")}, QHostInfo::NoError, 1s});
    dns.answer("www.bank.example", {{QHostAddress("9.9.9.9")}, QHostInfo::NoError, 1s});
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    controller.setApplicationProtocol("trojan");
    auto* apps = qobject_cast<ApplicationSplitDraft*>(controller.applicationDraft());
    expect(apps->addExecutable("C:\\Apps\\browser.exe").isEmpty(), "could not set up DNS admission fixture");
    SplitTunnelPolicy lastAdmitted;
    controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) { lastAdmitted = policy; return QString{}; });
    expect(controller.requestApplicationsEnabled(true).isEmpty(), "could not activate DNS admission fixture");
    QObject::connect(&controller, &SplitTunnelController::policyUpdated, [&] {
        expect(lastAdmitted == shared->policy(), "unadmitted DNS selectors reached the next Connect snapshot");
    });
    dns.advance(1s);
    drainCallbacks();
    expect(shared->policy().prefixes.empty() && shared->policy().domains == std::vector<std::string>{"bank.example"} &&
        shared->policy() == lastAdmitted &&
        shared->policy().applicationsMode == SplitTunnelMode::Exclude,
        "app exclusion DNS refresh lost destination policy or explicit admission");
    expect(controller.requestApplicationsEnabled(false).isEmpty() && lastAdmitted.applicationsMode == SplitTunnelMode::Off &&
        lastAdmitted.mode == SplitTunnelMode::Exclude && lastAdmitted.prefixes.empty() &&
        lastAdmitted.domains == std::vector<std::string>{"bank.example"},
        "app disable did not admit preserved resolved site exclusions");
}

void rejectedApplicationEditsAndPendingEnableRecoverSafely()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {}, false);
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    controller.setApplicationProtocol("vmess");
    auto* apps = qobject_cast<ApplicationSplitDraft*>(controller.applicationDraft());
    expect(apps->addExecutable("C:\\Apps\\original.exe").isEmpty() && controller.requestApplicationsEnabled(true).isEmpty(),
        "could not create active application fixture");
    const auto before = shared->policy();
    controller.setPolicyAdmission([](const SplitTunnelPolicy&) { return QStringLiteral("capability"); });
    expect(apps->addExecutable("C:\\Apps\\rejected.exe") == "capability" && apps->entries().size() == 1 &&
        shared->policy() == before, "rejected live application edit changed the saved or active list");
    {
        QSettings settings(file, QSettings::IniFormat);
        settings.setValue("splitTunnel/applicationsEnabledV1", false);
        settings.setValue("splitTunnel/applicationsPendingV1", true);
        settings.sync();
    }
    const auto recoveredShared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController recovered(recoveredShared, dns.options(file));
    expect(recovered.applicationsEnabled() && recovered.applicationsRecoveryNeeded() &&
        recoveredShared->validationError() == "admission" && recoveredShared->policy() == before,
        "crash during app enable lost retained guard or admitted startup Off");
    int calls = 0;
    recovered.setPolicyAdmission([&](const SplitTunnelPolicy& policy) {
        ++calls;
        expect(policy == before, "recovery changed saved application selectors");
        return QString{};
    });
    QSettings saved(file, QSettings::IniFormat);
    expect(calls == 1 && !recovered.applicationsRecoveryNeeded() && recoveredShared->validationError().empty() &&
        saved.value("splitTunnel/applicationsEnabledV1").toBool() &&
        !saved.value("splitTunnel/applicationsPendingV1").toBool(), "recovery did not finish durable enable preference");
}

void nestedAdmissionSerializesAllPolicyMutations()
{
    QTemporaryDir directory;
    const auto file = fixtureSettings(directory, {"9.9.9.9"}, false);
    LogicalDns dns;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    auto* inverse = qobject_cast<InverseSplitDraft*>(controller.inverseDraft());
    auto* apps = qobject_cast<ApplicationSplitDraft*>(controller.applicationDraft());
    expect(inverse->addEntry("8.8.8.8").isEmpty() && apps->setMode("include").isEmpty() &&
        apps->addExecutable("C:\\Apps\\original.exe").isEmpty() &&
        controller.requestInverseEnabled(true).isEmpty(), "could not prepare nested admission fixture");
    controller.setApplicationProtocol("trojan");
    SplitTunnelPolicy servicePolicy;
    bool exerciseNestedLoop = false;
    bool rejectedAll = false;
    int nestedTurns = 0;
    controller.setPolicyAdmission([&](const SplitTunnelPolicy& candidate) {
        if (exerciseNestedLoop) {
            QEventLoop loop;
            QTimer::singleShot(0, &loop, [&] {
                ++nestedTurns;
                rejectedAll = controller.mutationPending() && inverse->mutationPending() && apps->mutationPending() &&
                    inverse->removeEntry(0) == "busy" && inverse->addEntry("4.4.4.4") == "busy" &&
                    inverse->clear() == "busy" && apps->addExecutable("C:\\Apps\\other.exe") == "busy" &&
                    apps->removeEntry(0) == "busy" && apps->setMode("exclude") == "busy" && apps->clear() == "busy" &&
                    controller.requestInverseEnabled(false) == "busy" &&
                    controller.requestExclusionsEnabled(true) == "busy" &&
                    controller.requestApplicationsEnabled(true) == "busy" && controller.addEntry("1.0.0.1") == "busy" &&
                    !controller.reset() && !controller.clearDrafts();
                controller.removeEntry(0);
                controller.refresh();
                loop.quit();
            });
            loop.exec();
        }
        servicePolicy = candidate;
        return QString{};
    });
    QObject::connect(&controller, &SplitTunnelController::policyUpdated, [&] {
        expect(shared->policy() == servicePolicy, "published candidate differs from the service acknowledgment");
    });
    exerciseNestedLoop = true;
    expect(inverse->addEntry("1.1.1.1").isEmpty() && rejectedAll && nestedTurns == 1 &&
        inverse->entries() == QStringList{"8.8.8.8", "1.1.1.1"} && controller.entries() == QStringList{"9.9.9.9"} &&
        shared->policy() == servicePolicy && !controller.mutationPending(),
        "nested inverse admission changed or published a competing candidate");
    drainCallbacks();
    expect(nestedTurns == 1 && shared->policy() == servicePolicy, "deferred refresh re-admitted the stale list");
    rejectedAll = false;
    expect(controller.requestApplicationsEnabled(true).isEmpty() && rejectedAll && nestedTurns == 2 &&
        controller.applicationsEnabled() && shared->policy() == servicePolicy,
        "application enable did not share the inverse mutation gate");
    rejectedAll = false;
    expect(apps->addExecutable("C:\\Apps\\second.exe").isEmpty() && rejectedAll && nestedTurns == 3 &&
        apps->entries().size() == 2 && shared->policy() == servicePolicy,
        "application list admission did not share the inverse mutation gate");
    exerciseNestedLoop = false;
    LogicalDns reloadedDns;
    const auto reloadedShared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController reloaded(reloadedShared, reloadedDns.options(file));
    expect(reloadedShared->policy() == servicePolicy && !reloaded.mutationPending(),
        "saved split policy differs from its acknowledged and displayed candidate");
}

void liveApplicationListUsesOwnedSnapshotAndKeepsTheConnection()
{
    using namespace devour::agent;
    QTemporaryDir directory;
    LogicalDns dns;
    const auto file = fixtureSettings(directory, {}, false);
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    auto* apps = qobject_cast<ApplicationSplitDraft*>(controller.applicationDraft());
    controller.setApplicationProtocol("trojan");
    controller.setPolicyAdmission([](const SplitTunnelPolicy&) { return QString{}; });
    expect(apps->setMode("include").isEmpty() && apps->addExecutable("C:\\Apps\\first.exe").isEmpty() &&
        controller.requestApplicationsEnabled(true).isEmpty(), "could not prepare active app list");

    class RulesClient final : public ILocalAgentClient {
    public:
        LocalAgentCapabilities capabilities() override { return {.available = true, .liveRoutingRulesAvailable = true}; }
        LocalAgentResult stageProfile(StageProfileRequest) override { return {}; }
        LocalAgentResult setSplitTunnelPolicy(SplitTunnelPolicy) override { return {}; }
    } rulesClient;
    const SplitTunnelPolicy rules{.routingRulesEnabled = true, .routingFinal = RoutingRuleAction::Direct,
        .routingRules = {{.action = RoutingRuleAction::Proxy, .ips = {"203.0.113.8"}}}};
    expect(controller.publishRoutingRules(rules, false, &rulesClient).isEmpty(), "could not layer destination rules");

    auto service = shared->policy();
    int calls = 0;
    int restarts = 0;
    bool reject = false;
    QObject::connect(&controller, &SplitTunnelController::policyUpdated, [&] { ++restarts; });
    controller.setLiveApplicationPolicyAdmission([&](const SplitTunnelPolicy& policy) {
        ++calls;
        expect(controller.mutationPending() && apps->mutationPending() &&
            apps->clear() == "busy", "live admission bypassed the mutation gate");
        auto expected = service;
        expected.executables = policy.executables;
        std::vector<std::string> displayed;
        for (const auto& entry : apps->entries()) displayed.push_back(entry.toStdString());
        expect(expected == policy && shared->policy().executables == displayed,
            "live admission replaced selectors or published an unpersisted draft");
        if (reject) return QStringLiteral("admission");
        service = policy;
        return QString{};
    });
    controller.setApplicationConnectionState(true, true);
    controller.setApplicationRoutingCapabilities({.available = true, .applicationSplitTunnelAvailable = true});
    expect(!controller.liveApplicationPolicyAvailable() &&
        apps->addExecutable("C:\\Apps\\second.exe") == "disconnect" && calls == 0,
        "old agent was allowed to edit the active list");
    controller.setApplicationRoutingCapabilities({.available = true, .applicationSplitTunnelAvailable = true,
        .liveApplicationPolicyAvailable = true});
    expect(controller.liveApplicationPolicyAvailable() && apps->setMode("exclude") == "disconnect" &&
        controller.requestApplicationsEnabled(false) == "disconnect" && calls == 0, "live mode change was accepted");
    reject = true;
    expect(apps->addExecutable("C:\\Apps\\second.exe") == "admission" && apps->entries().size() == 1 &&
        shared->policy() == service && calls == 1, "failed live update changed the acknowledged draft");
    reject = false;
    expect(apps->addExecutable("C:\\Apps\\second.exe").isEmpty() && service.executables.size() == 2 &&
        shared->policy() == service && apps->removeEntry(0).isEmpty() && service.executables.size() == 1 &&
        shared->policy() == service && service.routingRulesEnabled && service.routingRules == rules.routingRules &&
        service.routingFinal == rules.routingFinal && calls == 3 && restarts == 0,
        "add/remove did not keep the ordered rules and final action without reconnect");
    const ApplicationSplitDraft reloaded(file);
    expect(reloaded.entries() == apps->entries(), "acknowledged live draft did not persist");
    const auto previous = service;
    const auto backup = file + ".backup";
    expect(QFile::rename(file, backup) && QDir().mkdir(file), "could not block draft storage");
    const auto storageError = apps->addExecutable("C:\\Apps\\third.exe");
    expect(QDir().rmdir(file) && QFile::rename(backup, file), "could not restore draft storage fixture");
    expect(storageError == "storage" && service == previous && shared->policy() == previous &&
        calls == 5 && restarts == 0, "storage failure did not restore the previous live policy");
    controller.setApplicationConnectionState(true, false);
    expect(apps->clear() == "disconnect" && calls == 5, "transitional session accepted a live edit");
}

void lostLiveApplicationReceiptReconcilesTheDraftAndService()
{
    using namespace devour::agent;
    QTemporaryDir directory;
    LogicalDns dns;
    const auto file = fixtureSettings(directory, {}, false);
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController controller(shared, dns.options(file));
    auto* apps = qobject_cast<ApplicationSplitDraft*>(controller.applicationDraft());
    SplitTunnelPolicy service;
    std::vector<SplitTunnelPolicy> liveRequests;
    controller.setApplicationProtocol("trojan");
    controller.setPolicyAdmission([&](const SplitTunnelPolicy& policy) {
        service = policy;
        return QString{};
    });
    expect(apps->addExecutable("C:\\Apps\\first.exe").isEmpty() &&
        controller.requestApplicationsEnabled(true).isEmpty(), "could not prepare active exclusion list");

    int lostReceipts = 1;
    bool changeConnection = false;
    int restarts = 0;
    QObject::connect(&controller, &SplitTunnelController::policyUpdated, [&] { ++restarts; });
    controller.setLiveApplicationPolicyAdmission([&](const SplitTunnelPolicy& policy) {
        liveRequests.push_back(policy);
        service = policy;
        if (changeConnection) controller.setApplicationConnectionState(true, false);
        if (lostReceipts > 0) {
            --lostReceipts;
            return QStringLiteral("pending");
        }
        return QString{};
    });
    const auto setConnected = [&] {
        controller.setApplicationConnectionState(true, true);
        controller.setApplicationRoutingCapabilities({.available = true, .applicationSplitTunnelAvailable = true,
            .liveApplicationPolicyAvailable = true});
    };
    setConnected();
    expect(apps->addExecutable("C:\\Apps\\browser.exe").isEmpty() &&
        liveRequests.size() == 2U && liveRequests[0] == liveRequests[1] &&
        shared->policy() == service && service.executables.size() == 2U &&
        ApplicationSplitDraft(file).entries() == apps->entries() &&
        !controller.liveApplicationPolicyRecoveryPending() && shared->validationError().empty() && restarts == 0,
        "lost receipt did not replay the exact committed edit and persist the acknowledged list");

    const auto saved = shared->policy();
    const auto savedEntries = apps->entries();
    lostReceipts = 3;
    expect(apps->removeEntry(0) == "pending" && service != saved && liveRequests.size() == 4U &&
        controller.liveApplicationPolicyRecoveryPending() && shared->validationError().empty() && shared->policy() == saved &&
        !controller.liveApplicationPolicyAvailable() && apps->entries() == savedEntries &&
        controller.mutationPending() && apps->clear() == "busy" &&
        controller.publishRoutingRules(std::nullopt, true, nullptr) == "busy",
        "repeated receipt loss failed to protect the saved draft and gate competing edits");
    controller.refresh();
    expect(service == saved && controller.liveApplicationPolicyRecoveryPending() && liveRequests.size() == 5U,
        "unconfirmed restoration was reported as settled");
    controller.refresh();
    expect(liveRequests.size() == 6U && liveRequests.back() == saved &&
        !controller.liveApplicationPolicyRecoveryPending() && shared->validationError().empty() &&
        shared->policy() == service && ApplicationSplitDraft(file).entries() == savedEntries && restarts == 0,
        "acknowledged restoration did not settle the saved exclusion list");

    changeConnection = true;
    lostReceipts = 1;
    expect(apps->removeEntry(0) == "pending" && service != saved && liveRequests.size() == 7U,
        "unknown edit was replayed after its original connection changed");
    controller.refresh();
    expect(controller.liveApplicationPolicyRecoveryPending() && service != saved,
        "a transitional connection was treated as safe for policy restoration");
    controller.setApplicationConnectionState(false, false);
    QEventLoop loop;
    QObject::connect(&controller, &SplitTunnelController::changed, &loop, [&] {
        if (!controller.liveApplicationPolicyRecoveryPending()) loop.quit();
    });
    QTimer::singleShot(5000, &loop, &QEventLoop::quit);
    loop.exec();
    expect(!controller.liveApplicationPolicyRecoveryPending() && shared->validationError().empty() &&
        service == saved && shared->policy() == saved && liveRequests.size() == 7U && restarts == 0,
        "disconnected recovery timer did not re-admit the saved policy before clearing uncertainty");
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
#ifdef _WIN32
        // Editable application and inverse draft fixtures require the Windows capability.
        {"application directions compose with sites and preserve protection", applicationActivationComposesWithSitesAndRejectsOppositeModes},
        {"application exclusions admit site DNS snapshots before publication", applicationExclusionsAdmitResolvedSiteUpdatesBeforePublishing},
        {"application admission and pending activation recover safely", rejectedApplicationEditsAndPendingEnableRecoverSafely},
        {"nested admission serializes inverse application and controller mutations", nestedAdmissionSerializesAllPolicyMutations},
        {"live application list preserves routing rules and connection", liveApplicationListUsesOwnedSnapshotAndKeepsTheConnection},
        {"lost live application receipt reconciles the draft and service", lostLiveApplicationReceiptReconcilesTheDraftAndService},
        {"inverse publishes dual-stack canonical selectors without system DNS", inversePublishesDualStackAndDomainsWithoutSystemDns},
#endif
        {"inverse and exclusion modes reject conflicts", inverseAndExclusionsRejectConflictsWithoutChangingEitherPolicy},
#ifdef _WIN32
        {"inverse capability admission protects saved live policy", inverseCapabilityRejectionPreservesModeAndActiveList},
        {"active inverse survives draft reset and full reset releases it", activeInverseListSurvivesInactiveDraftResetAndFullResetReleasesIt},
#endif
        {"corrupt saved inverse policy refuses connection", corruptSavedInversePolicyRefusesConnectionInsteadOfFallingBack},
        {"failed inverse admission supports explicit release", failedInverseAdmissionCanBeExplicitlyReleasedWithoutEnabledPreference},
        {"pending inverse enable intent recovers admission crash gap", pendingInverseIntentRecoversCrashBeforeEnabledPreferenceWasSaved},
        {"no-intent startup releases retained service policy explicitly", startupWithoutSplitIntentExplicitlyReleasesRetainedPolicy},
        {"saved enabled modes admit before the first connection snapshot", savedEnabledModesAdmitBeforeTheFirstConnectionSnapshot},
        {"no-intent startup gates connect and retries admission on reachability", unreachableStartupReleaseGatesConnectionAndRetriesWhenReachable},
        {"enabled empty exclusions do not authorize retained-policy release", enabledEmptyExclusionsNeverAuthorizeRetainedPolicyRelease},
        {"failed no-intent admission retries on its bounded timer", unreachableStartupReleaseRetriesAutomaticallyUntilAcknowledged},
        {"every enabled and pending preference protects retained policy", intentEligibilitySnapshotProtectsEveryEnabledAndPendingPreference},
#ifdef _WIN32
        {"pending enable revokes release permission before nested admission", pendingEnableWithdrawsReleasePermissionBeforeNestedAdmission},
#endif
        {"exclusions replace failed startup recovery with their selected policy", enablingExclusionsAfterFailedStartupReconcilesSelectedPolicy},
        {"numeric split policy precedes logical fifteen-second DNS", numericPolicyPrecedesFifteenSecondDnsAndSignalsReadySnapshots},
        {"partial DNS failure retains each hostname cache", partialDnsFailuresRetainOnlyTheFailedHostnameCache},
        {"refresh aborts bounded lookups and rejects stale generation", repeatedRefreshAbortsBoundedLookupsAndRejectsStaleGeneration},
        {"reset disable and duplicate names preserve canonical update signals", resetAndDisablePublishOnlyActualPolicyChanges},
#ifdef _WIN32
        {"draft reset rejects competing edits until publication completes", clearingDraftsRejectsSynchronousEditsWithoutChangingActivePolicy},
        {"full reset rejects competing edits until publication completes", fullResetRejectsSynchronousDraftEditsUntilPublicationCompletes},
#endif
        {"local and wide networks bypass, unroutable ranges do not", localAndWideNetworksBypassButUnroutableRangesDoNot},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
