#include "app/ClientSubscriptionController.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QEventLoop>
#include <QTimer>

#include <algorithm>
#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace std::chrono_literals;
using namespace devour::app;
using State = devour::client::SubscriptionEntitlementState;
using Stage = devour::client::SubscriptionReminderStage;
constexpr auto Audience = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr auto OtherAudience = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr auto OtherAccount = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

struct Clock {
    std::chrono::system_clock::time_point wall{std::chrono::seconds{1800000000}};
    std::chrono::steady_clock::time_point steady{std::chrono::seconds{1000}};
    ClientSubscriptionControllerOptions options() {
        return {.wallNow = [this] { return wall; }, .steadyNow = [this] { return steady; }};
    }
};

SubscriptionControllerScope scope(const std::uint64_t generation = 1)
{ return {"", Audience, generation}; }

ClientSubscriptionResourceSnapshot snapshot(const Clock& clock, const State state = State::Active)
{
    devour::client::SignedSubscriptionSnapshot value;
    value.version = 1;
    value.audience = Audience;
    value.issuedAt = value.asOf = clock.wall - 60s;
    value.metadataExpiresAt = clock.wall + 1h;
    value.plan = {"Synthetic plan", {{"ru", "Synthetic RU"}, {"en", "Synthetic EN"}, {"zh", "UTF8 \xf0\x9f\x8c\x90"}}};
    value.paidExpiresAt = state == State::Active ? clock.wall + 48h : clock.wall - 1h;
    value.graceUntil = state == State::Active ? value.paidExpiresAt + 24h : clock.wall + 24h;
    value.entitlementState = state;
    value.autoRenew = true;
    value.renewUrl = "https://t.me/fixture_bot?start=topup_fixture";
    value.deviceLimit = 3;
    value.traffic = {.usedBytes = 2048, .limitBytes = 1024, .deviceUsedBytes = 512};
    ClientSubscriptionResourceSnapshot result;
    result.signedValue = value;
    result.provenance = SubscriptionProvenance::SignedSchema2;
    result.audience = Audience;
    result.available = result.authenticated = result.freshSigned = true;
    result.freshnessDeadline = clock.steady + 1h;
    result.actionableDeadline = clock.steady + 1h;
    return result;
}

class Ledger final : public ISubscriptionNotificationLedger {
public:
    std::vector<SubscriptionNotificationKey> keys;
    int calls{0}, commits{0};
    SubscriptionNotificationClaim forced{SubscriptionNotificationClaim::Claimed};
    std::function<void()> onClaim;
    SubscriptionNotificationClaim claim(const SubscriptionNotificationKey& key) override {
        ++calls;
        if (onClaim) onClaim();
        if (forced != SubscriptionNotificationClaim::Claimed) return forced;
        const auto same = [&key](const auto& known) { return known.accountScope == key.accountScope &&
            known.audience == key.audience && known.paidExpiryUnixSeconds == key.paidExpiryUnixSeconds; };
        auto found = std::ranges::find_if(keys, same);
        if (found != keys.end()) {
            if (found->stage >= key.stage) return SubscriptionNotificationClaim::AlreadyClaimed;
            *found = key;
        } else keys.push_back(key);
        ++commits;
        return SubscriptionNotificationClaim::Claimed;
    }
};

struct Notifications {
    std::shared_ptr<Ledger> ledger{std::make_shared<Ledger>()};
    bool available{false};
    SubscriptionNotificationDelivery result{SubscriptionNotificationDelivery::Submitted};
    std::vector<SubscriptionNotification> delivered;
    std::vector<SubscriptionControllerScope> requestedScopes;
    void inject(ClientSubscriptionControllerOptions& options) {
        options.notificationsAvailable = [this] { return available; };
        options.ledgerForScope = [this](const auto& key) { requestedScopes.push_back(key); return ledger; };
        options.notify = [this](const auto& notification) {
            expect(ledger->commits > 0, "durable claim precedes capable sink");
            delivered.push_back(notification);
            return result;
        };
    }
};

void signedCardPreservesFieldsAndNullableValues()
{
    Clock clock;
    ClientSubscriptionController controller(clock.options());
    controller.setLocale("en");
    auto data = snapshot(clock);
    controller.setSnapshot(data, scope());
    const auto card = controller.subscription();
    expect(card.value("available").toBool() && card.value("signed").toBool() && card.value("fresh").toBool(), "signed fresh provenance explicit");
    expect(card.value("title").toString() == "Synthetic EN" && card.value("entitlementState") == "active", "localized title and signed state");
    expect(card.value("expiresAt").toDateTime() != card.value("metadataExpiresAt").toDateTime(), "paid expiry distinct from metadata expiry");
    expect(card.value("usedBytes").toDouble() == 2048 && card.value("deviceUsedBytes").toDouble() == 512 &&
        card.value("overLimit").toBool() && card.value("trafficFraction").toDouble() == 1.0, "plan/device traffic separate and overage clamped");
    expect(!card.contains("renewUrl") && !card.contains("audience") && !card.contains("accountScope"), "UI has no raw action/scope identifiers");
    data.signedValue->graceUntil.reset();
    data.signedValue->deviceLimit.reset();
    data.signedValue->traffic.limitBytes.reset();
    controller.setSnapshot(data, scope(), true, true);
    const auto nullable = controller.subscription();
    expect(!nullable.value("graceUntil").isValid() && !nullable.value("deviceLimit").isValid() &&
        nullable.value("unlimited").toBool() && nullable.value("busy").toBool(), "null means absence, not invented zero slots");
    controller.setLocale("zh");
    expect(controller.subscription().value("title").toString().contains(QString::fromUtf8("\xf0\x9f\x8c\x90")), "supplementary Unicode title retained");
}

void legacyInformationalNeverGetsActionAuthority()
{
    Clock clock;
    int opened = 0;
    auto options = clock.options();
    options.openUrl = [&](const QUrl&) { ++opened; return true; };
    Notifications sink;
    sink.available = true;
    sink.inject(options);
    ClientSubscriptionController controller(options);
    ClientSubscriptionResourceSnapshot legacy;
    legacy.provenance = SubscriptionProvenance::LegacyInformational;
    legacy.available = true;
    legacy.legacyValue = devour::client::SubscriptionStatus{.available = true, .title = "Legacy fixture",
        .expiresAtUnixSeconds = 1800000010, .autoRenew = true, .usedBytes = 100, .deviceUsedBytes = 50};
    controller.setSnapshot(legacy, {"", "", 1});
    const auto card = controller.subscription();
    expect(card.value("available").toBool() && !card.value("signed").toBool() && !card.value("fresh").toBool() &&
        card.value("title") == "Legacy fixture", "old informational card retained even without bound device profile");
    expect(!card.value("asOf").isValid() && !card.value("graceUntil").isValid() && !card.value("deviceLimit").isValid(), "legacy does not invent signed fields");
    expect(!controller.renewSubscription() && opened == 0 && sink.ledger->calls == 0 && sink.delivered.empty(), "legacy cannot renew or notify");
    legacy.signedValue = snapshot(clock).signedValue;
    controller.setSnapshot(legacy, scope());
    expect(!controller.subscription().value("available").toBool(), "mixed signed/legacy DTO denied");
}

void currentRenewalUsesOnlyValidatedSnapshot()
{
    Clock clock;
    std::vector<QUrl> opened;
    auto options = clock.options();
    options.openUrl = [&](const QUrl& url) { opened.push_back(url); return true; };
    ClientSubscriptionController controller(options);
    auto data = snapshot(clock);
    controller.setSnapshot(data, scope());
    expect(controller.renewAvailable() && controller.renewSubscription() && opened.size() == 1 &&
        opened.front().toString() == "https://t.me/fixture_bot?start=topup_fixture", "current validated deep link goes to injected opener");
    for (const std::string url : {"http://t.me/fixture_bot?start=topup", "https://t.me:443/fixture_bot?start=topup",
            "https://user@t.me/fixture_bot?start=topup", "https://t.me/fixture_bot?start=topup&other=1",
            "https://t.me/fixture_bot?start=topup#fragment", "https://T.me/fixture_bot?start=topup",
            "https://t.me/fixture_bot/extra?start=topup", "https://t.me/fixture_bot?start=%74opup", "https://example.com/"}) {
        data.signedValue->renewUrl = url;
        controller.setSnapshot(data, scope());
        expect(!controller.renewSubscription() && opened.size() == 1, "unsafe deep link never reaches opener");
    }
    controller.setSnapshot(snapshot(clock), {OtherAccount, OtherAudience, 2});
    expect(!controller.renewSubscription() && !controller.subscription().value("available").toBool(), "audience switch denies stale snapshot");
}

void defaultAndThrowingOpenersNeverLaunchAnything()
{
    Clock clock;
    ClientSubscriptionController disabled(clock.options());
    disabled.setSnapshot(snapshot(clock), scope());
    expect(!disabled.renewSubscription(), "default no OS/browser opener");
    auto options = clock.options();
    options.openUrl = [](const QUrl&) -> bool { throw std::runtime_error("synthetic opener fault"); };
    ClientSubscriptionController throwing(options);
    throwing.setSnapshot(snapshot(clock), scope());
    expect(!throwing.renewSubscription(), "opener exception contained");
}

void bothAbsoluteLeasesAndCapabilityLatchAreRequired()
{
    Clock clock;
    auto options = clock.options();
    int opened = 0;
    options.openUrl = [&](const QUrl&) { ++opened; return true; };
    ClientSubscriptionController controller(options);
    auto data = snapshot(clock);
    for (int missing = 0; missing < 2; ++missing) {
        auto incomplete = data;
        if (missing == 0) incomplete.freshnessDeadline.reset(); else incomplete.actionableDeadline.reset();
        controller.setSnapshot(incomplete, scope());
        expect(!controller.renewAvailable() && !controller.subscription().value("fresh").toBool(), "missing lease does not authorize action");
    }
    data.capabilityUnavailable = true;
    controller.setSnapshot(data, scope());
    expect(!controller.renewSubscription() && controller.error() == "capability_unavailable" && opened == 0, "post-acquisition404 withdraws fresh action");
    controller.setSnapshot(data, scope());
    expect(!controller.renewAvailable(), "immutable304 delivery does not clear runtime capability latch");
    data.capabilityUnavailable = false;
    data.signedValue->version = 2;
    controller.setSnapshot(data, scope());
    expect(controller.renewSubscription() && opened == 1, "runtime modified/durable authority can recover");
    clock.steady += 3601s;
    clock.wall -= 1s;
    controller.setSnapshot(data, scope());
    expect(!controller.renewSubscription() && opened == 1, "UI redelivery never reanchors expired absolute lease");
}

void activeAndGraceInnerBoundariesNeverRevive()
{
    for (const auto state : {State::Active, State::Grace}) {
        Clock clock;
        Notifications sink;
        sink.available = true;
        auto options = clock.options();
        sink.inject(options);
        int opened = 0;
        options.openUrl = [&](const QUrl&) { ++opened; return true; };
        ClientSubscriptionController controller(options);
        auto original = snapshot(clock, state);
        original.signedValue->metadataExpiresAt = clock.wall + 600s;
        original.freshnessDeadline = clock.steady + 600s;
        original.actionableDeadline = clock.steady + 10s;
        if (state == State::Active) original.signedValue->paidExpiresAt = clock.wall + 10s;
        else original.signedValue->graceUntil = clock.wall + 10s;
        controller.setSnapshot(original, scope());
        expect(controller.renewAvailable(), "inner-boundary source current initially");
        const auto delivered = sink.delivered.size();
        const auto claims = sink.ledger->calls;
        clock.wall += 11s;
        clock.steady += 11s;
        controller.reevaluateNotifications();
        expect(!controller.renewAvailable(), "elapsed inner boundary closes action");
        clock.wall -= 5s;
        controller.setSnapshot(original, scope());
        expect(!controller.renewSubscription() && !controller.subscription().value("fresh").toBool() &&
            sink.delivered.size() == delivered && sink.ledger->calls == claims && opened == 0,
            "wall rollback/new UI delivery cannot renew or claim inside still-fresh outer envelope");
    }
}

void freshNewGracePublicationAllowsT0()
{
    Clock clock;
    Notifications sink;
    sink.available = true;
    auto options = clock.options();
    sink.inject(options);
    ClientSubscriptionController controller(options);
    auto active = snapshot(clock);
    active.signedValue->paidExpiresAt = active.signedValue->metadataExpiresAt = clock.wall + 10s;
    active.actionableDeadline = active.freshnessDeadline = clock.steady + 10s;
    controller.setSnapshot(active, scope());
    const auto initial = sink.delivered.size();
    clock.wall += 10s;
    clock.steady += 10s;
    controller.reevaluateNotifications();
    expect(sink.delivered.size() == initial && !controller.reminder().value("available").toBool(), "exact T0 waits for refreshed publication");
    auto grace = snapshot(clock, State::Grace);
    grace.signedValue->version = 2;
    grace.signedValue->issuedAt = grace.signedValue->asOf = clock.wall;
    grace.signedValue->paidExpiresAt = active.signedValue->paidExpiresAt;
    controller.setSnapshot(grace, scope());
    expect(sink.delivered.size() == initial + 1 && sink.delivered.back().stage == Stage::T0 &&
        sink.delivered.back().body.contains("Grace period") && !sink.delivered.back().body.contains("disconnected"),
        "fresh grace T0 describes paid/grace period without VPN claim");
}

void trayUnavailableHasNoClaimAndSubmissionIsDeduped()
{
    Clock clock;
    Notifications sink;
    auto options = clock.options();
    sink.inject(options);
    ClientSubscriptionController controller(options);
    const auto data = snapshot(clock);
    controller.setSnapshot(data, scope());
    expect(controller.reminder().value("stage") == "T-3" && sink.ledger->calls == 0 &&
        sink.delivered.empty() && controller.notificationError() == "notifications_unavailable", "unavailable tray leaves inline candidate unclaimed");
    sink.available = true;
    controller.reevaluateNotifications();
    expect(sink.delivered.size() == 1 && sink.ledger->commits == 1, "available tray claims then submits");
    controller.setLocale("fr");
    controller.setSnapshot(data, scope());
    controller.reevaluateNotifications();
    expect(sink.delivered.size() == 1 && sink.ledger->commits == 1, "locale/poll/immutable delivery does not duplicate");
    ClientSubscriptionController restarted(options);
    restarted.setSnapshot(data, scope());
    expect(sink.delivered.size() == 1, "restarted presenter uses same persisted ledger contract");
}

void latestStageAndRollbackCannotFloodEarlierStage()
{
    Clock clock;
    Notifications sink;
    sink.available = true;
    auto options = clock.options();
    sink.inject(options);
    ClientSubscriptionController controller(options);
    auto data = snapshot(clock);
    data.signedValue->paidExpiresAt = clock.wall + 1h;
    controller.setSnapshot(data, scope());
    expect(sink.delivered.size() == 1 && sink.delivered.front().stage == Stage::T1, "offline catchup sends only latest T1");
    clock.wall -= 25h;
    data.signedValue->issuedAt = data.signedValue->asOf = clock.wall - 1s;
    data.signedValue->metadataExpiresAt = clock.wall + 1h;
    data.signedValue->version = 2;
    controller.setSnapshot(data, scope());
    expect(controller.reminder().value("stage") == "T-3" && sink.delivered.size() == 1, "ledger highest-stage prevents delayed T3 after clock rollback");
    data.signedValue->paidExpiresAt += 1s;
    controller.setSnapshot(data, scope());
    expect(sink.delivered.size() == 2, "different signed paid expiry starts new reminder cycle");
}

void failureAfterClaimCannotRepeatDelivery()
{
    Clock clock;
    Notifications sink;
    sink.available = true;
    sink.result = SubscriptionNotificationDelivery::Failed;
    auto options = clock.options();
    sink.inject(options);
    ClientSubscriptionController controller(options);
    const auto data = snapshot(clock);
    controller.setSnapshot(data, scope());
    expect(sink.delivered.size() == 1 && sink.ledger->commits == 1 &&
        controller.notificationError() == "notification_delivery_failed", "failed sink follows committed claim");
    controller.reevaluateNotifications();
    ClientSubscriptionController restarted(options);
    restarted.setSnapshot(data, scope());
    expect(sink.delivered.size() == 1, "claim-before-delivery permits one loss and prevents flood on restart");
}

void ledgerFaultsAndCacheFaultLeaveCardUsable()
{
    Clock clock;
    Notifications sink;
    sink.available = true;
    sink.ledger->forced = SubscriptionNotificationClaim::StorageFailure;
    auto options = clock.options();
    sink.inject(options);
    ClientSubscriptionController controller(options);
    auto data = snapshot(clock);
    controller.setSnapshot(data, scope());
    expect(controller.notificationError() == "ledger_failure" && sink.delivered.empty() &&
        controller.subscription().value("available").toBool() && controller.renewAvailable(), "ledger fault blocks automatic delivery only");
    data.cacheError = devour::profile::ManifestCacheError::WriteFailure;
    controller.setSnapshot(data, scope());
    expect(controller.error() == "cache_failure" && !controller.renewAvailable() && sink.delivered.empty() &&
        controller.subscription().value("title").toString().startsWith("Synthetic"), "cache fault retains authenticated info but no action/reminder");
    data.cacheError = devour::profile::ManifestCacheError::None;
    data.signedValue->consistency = devour::client::SubscriptionConsistency::AsOfBeforeIssued;
    controller.setSnapshot(data, scope());
    expect(controller.error() == "invalid_subscription" && !controller.renewAvailable(), "inconsistent historical data not fresh authority");
}

void reentrantScopeChangeOrExpiryDuringClaimSuppressesSink()
{
    for (const bool changeScope : {true, false}) {
        Clock clock;
        Notifications sink;
        sink.available = true;
        auto options = clock.options();
        sink.inject(options);
        ClientSubscriptionController controller(options);
        sink.ledger->onClaim = [&] {
            if (changeScope) controller.setSnapshot(snapshot(clock), {OtherAccount, OtherAudience, 2});
            else clock.steady += 2h;
        };
        controller.setSnapshot(snapshot(clock), scope());
        expect(sink.ledger->commits == 1 && sink.delivered.empty(), "current authority rechecked after atomic claim, lost notification not delivered under new scope");
    }
}

void notificationActivationOnlyFocusesAndExplicitClockRefreshesBindings()
{
    Clock clock;
    int focuses = 0, opened = 0, changes = 0;
    auto options = clock.options();
    options.openUrl = [&](const QUrl&) { ++opened; return true; };
    ClientSubscriptionController controller(options);
    QObject::connect(&controller, &ClientSubscriptionController::focusRenewalRequested, [&] { ++focuses; });
    QObject::connect(&controller, &ClientSubscriptionController::changed, [&] { ++changes; });
    controller.setSnapshot(snapshot(clock), scope());
    controller.notificationActivated();
    expect(focuses == 1 && opened == 0, "OS message click focuses card without opening payment");
    const auto before = changes;
    clock.steady += 2h;
    controller.reevaluateNotifications();
    expect(changes > before && !controller.renewAvailable(), "fake clock/wake refreshes bindings even without candidate");
}

void timerUsesCapturedActionBoundary()
{
    Clock clock;
    auto data = snapshot(clock);
    data.signedValue->paidExpiresAt = clock.wall + 10ms;
    data.actionableDeadline = clock.steady + 10ms;
    ClientSubscriptionController controller(clock.options());
    int changes = 0;
    QObject::connect(&controller, &ClientSubscriptionController::changed, [&] { ++changes; });
    controller.setSnapshot(data, scope());
    const auto before = changes;
    clock.wall += 10ms;
    clock.steady += 10ms;
    QEventLoop loop;
    QTimer::singleShot(25, &loop, &QEventLoop::quit);
    loop.exec();
    expect(changes > before && !controller.renewAvailable(), "timer announces immutable inner authority expiry");
}

void timerArithmeticSaturatesForExtremeWallAndEarlyPaidDate()
{
    Clock clock;
    auto options = clock.options();
    int opened = 0;
    options.openUrl = [&](const QUrl&) { ++opened; return true; };
    ClientSubscriptionController controller(options);
    auto data = snapshot(clock, State::Suspended);
    const auto firstWholeSecond = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::duration::min());
    data.signedValue->paidExpiresAt = std::chrono::system_clock::time_point{
        std::chrono::duration_cast<std::chrono::system_clock::duration>(firstWholeSecond)};
    data.signedValue->graceUntil.reset();
    controller.setSnapshot(data, scope());
    expect(controller.renewSubscription() && opened == 1, "administrative suspended early paid date remains renewal-compatible without subtracting72h");
    clock.wall = std::chrono::system_clock::time_point::min();
    controller.setSnapshot(data, scope());
    expect(!controller.renewAvailable() && controller.subscription().value("available").toBool(), "opposite wall/deadline extremes saturate safely and keep only informational display");
    clock.wall = std::chrono::system_clock::time_point::max();
    controller.setSnapshot(data, scope());
    expect(!controller.renewSubscription() && opened == 1, "wall max has no fresh authority or future timer");
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication application(argc, argv);
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"signed card fields counters nulls and Unicode", signedCardPreservesFieldsAndNullableValues},
        {"legacy informational has no authority", legacyInformationalNeverGetsActionAuthority},
        {"validated current renewal and unsafe links", currentRenewalUsesOnlyValidatedSnapshot},
        {"default and throwing opener", defaultAndThrowingOpenersNeverLaunchAnything},
        {"immutable leases and unavailable capability", bothAbsoluteLeasesAndCapabilityLatchAreRequired},
        {"Active Grace inner expiry never revives", activeAndGraceInnerBoundariesNeverRevive},
        {"exact T0 requires fresh new grace", freshNewGracePublicationAllowsT0},
        {"tray availability claim order and dedup", trayUnavailableHasNoClaimAndSubmissionIsDeduped},
        {"latest stage rollback and new paid cycle", latestStageAndRollbackCannotFloodEarlierStage},
        {"sink failure at most once across restart", failureAfterClaimCannotRepeatDelivery},
        {"ledger cache and semantic fault isolation", ledgerFaultsAndCacheFaultLeaveCardUsable},
        {"scope and expiry change during atomic claim", reentrantScopeChangeOrExpiryDuringClaimSuppressesSink},
        {"notification focus and explicit clock change", notificationActivationOnlyFocusesAndExplicitClockRefreshesBindings},
        {"captured action expiry timer", timerUsesCapturedActionBoundary},
        {"extreme clock and early paid timer arithmetic", timerArithmeticSaturatesForExtremeWallAndEarlyPaidDate},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
