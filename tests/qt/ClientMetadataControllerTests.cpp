#include "app/ClientMetadataController.h"

#include <QCoreApplication>
#include <QEventLoop>
#include <QFile>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <QVariantMap>

#include <array>
#include <chrono>
#include <functional>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using devour::app::ClientMetadataController;
using devour::app::ClientMetadataControllerOptions;
using devour::app::ClientMetadataSnapshot;
using devour::client::ClientNotice;

constexpr auto Audience = "12345678-1234-1234-1234-123456789abc";
constexpr auto OtherAudience = "23456789-1234-1234-1234-123456789abc";
constexpr std::uint64_t LargeRevision = 9223372036854775807ULL;

void expect(const bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

struct Clock {
    std::chrono::system_clock::time_point wall{std::chrono::seconds{1800000000}};
    std::chrono::steady_clock::time_point steady{std::chrono::seconds{1000}};
    [[nodiscard]] ClientMetadataControllerOptions options() {
        return {.wallNow = [this] { return wall; }, .steadyNow = [this] { return steady; }};
    }
};

ClientMetadataSnapshot snapshot(const Clock& clock, const std::uint64_t revision = LargeRevision)
{
    ClientMetadataSnapshot result;
    result.audience = Audience;
    result.locale = "ru";
    result.context.currentAppVersion = devour::profile::SemanticVersion{0, 3, 47};
    result.context.keys = {{"entry_a", "exit_a", "wireguard"}, {"entry_b", "exit_b", "amneziawg"}};
    devour::client::NoticeSnapshot notices;
    notices.version = 1;
    notices.audience = result.audience;
    notices.locale = result.locale;
    notices.issuedAt = clock.wall - 1s;
    notices.expiresAt = clock.wall + 600s;
    notices.notices = {ClientNotice{
        .id = "synthetic_notice", .revision = revision,
        .startsAt = clock.wall - 1s, .endsAt = clock.wall + 400s,
        .severity = devour::client::NoticeSeverity::Warning,
        .textUtf8 = "Synthetic plain text", .target = {},
        .action = devour::client::NoticeAction{"https://example.com/support?source=notice", "https://example.com"},
    }};
    result.notices.value = std::move(notices);
    result.notices.available = result.notices.fresh = true;
    result.notices.freshnessDeadline = clock.steady + 600s;
    result.noticeEndDeadlines.push_back({result.audience, "synthetic_notice", revision, clock.steady + 400s});
    devour::client::StatusSnapshot status;
    status.version = 1;
    status.issuedAt = clock.wall - 1s;
    status.expiresAt = clock.wall + 600s;
    status.asOf = clock.wall;
    std::size_t index = 0;
    for (const char* role : {"entry", "exit"}) {
        for (const char* protocol : {"wireguard", "amneziawg", "vless", "hysteria2", "openvpn"}) {
            status.services[index++] = {role, protocol, devour::client::ServiceState::Up};
        }
    }
    result.status.value = std::move(status);
    result.status.available = result.status.fresh = true;
    result.status.freshnessDeadline = clock.steady + 600s;
    return result;
}

void waitFor(const int milliseconds)
{
    QEventLoop loop;
    QTimer::singleShot(milliseconds, &loop, &QEventLoop::quit);
    loop.exec();
}

void exactRevisionAndTypedRows()
{
    Clock clock;
    auto options = clock.options();
    options.actionOriginAllowed = [](std::string_view origin) { return origin == "https://example.com"; };
    ClientMetadataController controller(options);
    controller.setSnapshot(snapshot(clock));
    const auto rows = controller.notices();
    expect(rows.size() == 1, "one current notice");
    const auto row = rows.front().toMap();
    expect(row.value("revision").metaType().id() == QMetaType::QString &&
        row.value("revision").toString() == QStringLiteral("9223372036854775807"), "exact decimal revision avoids QML double");
    expect(row.value("text").toString() == QStringLiteral("Synthetic plain text"), "typed plain text");
    expect(row.value("actionAvailable").toBool() && !row.contains("url") && !row.contains("origin"), "UI has availability but no URL authority");
    const auto services = controller.services();
    expect(services.size() == 10 && services.front().toMap().value("role").toString() == "entry" &&
        services.back().toMap().value("protocol").toString() == "openvpn", "canonical bounded status rows");
}

void clickRechecksCurrentAuthorityAndRevision()
{
    Clock clock;
    bool authorized = true;
    int calls = 0;
    auto options = clock.options();
    options.actionOriginAllowed = [&](std::string_view origin) { return authorized && origin == "https://example.com"; };
    options.openUrl = [&](const QUrl& url) { ++calls; return url.host() == "example.com"; };
    ClientMetadataController controller(options);
    auto state = snapshot(clock);
    controller.setSnapshot(state);
    expect(controller.openNoticeAction("synthetic_notice", "9223372036854775807") && calls == 1, "injected opener accepts current valid action");
    authorized = false;
    expect(!controller.openNoticeAction("synthetic_notice", "9223372036854775807") && calls == 1, "authority removed after display prevents click");
    authorized = true;
    for (const QString revision : {QStringLiteral("09223372036854775807"), QStringLiteral("9.223372036854775e18"),
            QStringLiteral("9223372036854775808"), QStringLiteral("+1"), QStringLiteral("0")}) {
        expect(!controller.openNoticeAction("synthetic_notice", revision), "noncanonical/out-of-range revisions fail closed");
    }
    state.notices.value->notices.front().revision = 12;
    controller.setSnapshot(state);
    expect(!controller.openNoticeAction("synthetic_notice", "9223372036854775807"), "displayed stale revision is not current authority");
    state.audience = OtherAudience;
    controller.setSnapshot(state);
    expect(controller.notices().isEmpty() && !controller.openNoticeAction("synthetic_notice", "12"), "audience mismatch hides actions and text");
}

void absoluteDeadlineAndExpiryAreCheckedByGetters()
{
    Clock clock;
    int calls = 0;
    auto options = clock.options();
    options.actionOriginAllowed = [](std::string_view) { return true; };
    options.openUrl = [&](const QUrl&) { ++calls; return true; };
    ClientMetadataController controller(options);
    const auto original = snapshot(clock);
    controller.setSnapshot(original);
    clock.steady += 601s;
    clock.wall -= 1s;
    expect(controller.notices().isEmpty() && controller.noticesError() == "expired", "wall rollback never revives elapsed absolute lease");
    expect(!controller.openNoticeAction("synthetic_notice", "9223372036854775807") && calls == 0, "expired click has no opener call");
    controller.setSnapshot(original);
    expect(controller.notices().isEmpty(), "redelivery of immutable snapshot does not reanchor lease");
    auto missingDeadline = snapshot(clock);
    missingDeadline.notices.freshnessDeadline.reset();
    missingDeadline.status.freshnessDeadline.reset();
    controller.setSnapshot(missingDeadline);
    expect(controller.notices().isEmpty() && controller.services().front().toMap().value("state") == "UNKNOWN", "missing monotonic authority fails closed");
}

void noticeTargetWindowAndLocaleAreRechecked()
{
    Clock clock;
    ClientMetadataController controller(clock.options());
    auto state = snapshot(clock);
    auto& notice = state.notices.value->notices.front();
    notice.target.entries = {"entry_a"};
    notice.target.exits = {"exit_b"};
    controller.setSnapshot(state);
    expect(controller.notices().isEmpty(), "selectors cannot combine two unrelated key tuples");
    notice.target.exits = {"exit_a"};
    notice.target.appLt = devour::profile::SemanticVersion{0, 3, 48};
    controller.setSnapshot(state);
    expect(controller.notices().size() == 1, "same tuple and numeric app_lt match");
    state.context.keys.front().exit.reset();
    controller.setSnapshot(state);
    expect(controller.notices().isEmpty(), "unknown canonical exit cannot match an exit target");
    notice.target = {};
    notice.startsAt = clock.wall + 1s;
    controller.setSnapshot(state);
    expect(controller.notices().isEmpty(), "future start hidden");
    clock.wall += 1s;
    expect(controller.notices().size() == 1, "start is inclusive even before timer delivery");
    clock.wall = notice.endsAt;
    expect(controller.notices().isEmpty(), "end is exclusive even before timer delivery");
    controller.setLocale("en");
    expect(controller.notices().isEmpty() && controller.locale() == "en", "locale switch immediately removes old namespace");
    controller.setLocale("../ru");
    expect(controller.locale() == "en", "untrusted locale is rejected");
}

void rowEndDeadlineCannotReviveAfterWallRollback()
{
    Clock clock;
    int opened = 0;
    auto options = clock.options();
    options.actionOriginAllowed = [](std::string_view) { return true; };
    options.openUrl = [&](const QUrl&) { ++opened; return true; };
    ClientMetadataController controller(options);
    auto original = snapshot(clock);
    original.notices.value->issuedAt = clock.wall - 60s;
    original.notices.value->notices.front().endsAt = clock.wall + 10s;
    original.noticeEndDeadlines.front().deadline = clock.steady + 10s;
    controller.setSnapshot(original);
    expect(controller.notices().size() == 1, "row starts current");
    clock.wall += 11s;
    clock.steady += 11s;
    expect(controller.notices().isEmpty(), "row ends before outer envelope");
    clock.wall -= 5s;
    expect(controller.notices().isEmpty() && !controller.openNoticeAction("synthetic_notice", "9223372036854775807") &&
        opened == 0, "wall rollback cannot revive row action within fresh envelope");
    // A repeated immutable 200/304 arrives as the same captured snapshot.
    controller.setSnapshot(original);
    expect(controller.notices().isEmpty(), "idempotent delivery cannot renew row deadline");
    original.notices.value->version = 2;
    original.notices.value->issuedAt = clock.wall;
    original.locale = original.notices.value->locale = "en";
    controller.setSnapshot(original);
    expect(controller.notices().isEmpty(), "new outer revision and locale retain elapsed immutable row deadline");
    auto missing = snapshot(clock);
    missing.noticeEndDeadlines.clear();
    controller.setSnapshot(missing);
    expect(controller.notices().isEmpty(), "missing row deadline cannot create fresh row authority");
}

void statusAgingNeverCarriesAHealthyState()
{
    Clock clock;
    ClientMetadataController controller(clock.options());
    const auto original = snapshot(clock);
    controller.setSnapshot(original);
    clock.wall += 300s;
    expect(controller.services().front().toMap().value("state") == "UP", "300 second status boundary included");
    clock.wall += 1ms;
    expect(controller.services().front().toMap().value("state") == "UNKNOWN", "old as_of forces UNKNOWN immediately");
    auto future = snapshot(clock);
    future.status.value->asOf = clock.wall + 1ms;
    controller.setSnapshot(future);
    expect(controller.services().front().toMap().value("state") == "UNKNOWN", "future as_of has no healthy fallback");
    future.status.value.reset();
    controller.setSnapshot(future);
    expect(controller.services().size() == 10 && controller.services().back().toMap().value("state") == "UNKNOWN", "missing status keeps canonical UNKNOWN rows");
    auto stricter = snapshot(clock);
    stricter.status.value->maximumAge = 30s;
    controller.setSnapshot(stricter);
    clock.wall += 30s;
    expect(controller.services().front().toMap().value("state") == "UP", "stricter local maximum age boundary included");
    clock.wall += 1ms;
    expect(controller.services().front().toMap().value("state") == "UNKNOWN", "typed maximumAge preserved by UI getters");
}

void dismissalScopeAndRevisionAreExact()
{
    Clock clock;
    ClientMetadataController controller(clock.options());
    auto state = snapshot(clock);
    controller.setSnapshot(state);
    expect(controller.dismissNotice("synthetic_notice", "9223372036854775807") && controller.notices().isEmpty(), "exact current notice dismissed");
    state.locale = state.notices.value->locale = "en";
    controller.setSnapshot(state);
    expect(controller.notices().isEmpty(), "dismissal identity crosses locale for same audience/id/revision");
    state.audience = state.notices.value->audience = OtherAudience;
    state.noticeEndDeadlines.front().audience = state.audience;
    controller.setSnapshot(state);
    expect(controller.notices().size() == 1, "another audience has independent dismissal");
    state.audience = state.notices.value->audience = Audience;
    state.noticeEndDeadlines.front().audience = state.audience;
    state.notices.value->notices.front().revision = LargeRevision - 1;
    state.noticeEndDeadlines.front().revision = LargeRevision - 1;
    controller.setSnapshot(state);
    expect(controller.notices().size() == 1, "adjacent large revision is independent and exact");
}

void explicitTemporaryIniRoundTripContainsOnlyIdentifiers()
{
    QTemporaryDir directory;
    expect(directory.isValid(), "temporary settings path");
    Clock clock;
    auto options = clock.options();
    options.dismissalSettingsPath = directory.filePath("dismissals.ini");
    {
        ClientMetadataController controller(options);
        controller.setSnapshot(snapshot(clock));
        expect(controller.dismissNotice("synthetic_notice", "9223372036854775807") && controller.dismissalError() == "none", "temporary explicit ini write");
    }
    QFile file(options.dismissalSettingsPath);
    expect(file.open(QIODevice::ReadOnly), "read own synthetic ini");
    const auto bytes = file.readAll();
    expect(bytes.contains("9223372036854775807") && !bytes.contains("example.com") &&
        !bytes.contains("Synthetic plain text") && bytes.size() < 65536, "bounded persistence stores identifiers only");
    ClientMetadataController restarted(options);
    restarted.setSnapshot(snapshot(clock));
    expect(restarted.notices().isEmpty() && restarted.dismissalError() == "none", "exact dismissal survives restart");
}

void malformedOversizedAndWriteFailureAreCosmetic()
{
    QTemporaryDir directory;
    expect(directory.isValid(), "temporary directory");
    Clock clock;
    const auto runInvalid = [&](const QByteArray& bytes) {
        auto options = clock.options();
        options.dismissalSettingsPath = directory.filePath("invalid.ini");
        QFile file(options.dismissalSettingsPath);
        expect(file.open(QIODevice::WriteOnly | QIODevice::Truncate), "write synthetic malformed settings");
        expect(file.write(bytes) == bytes.size(), "complete synthetic fixture");
        file.close();
        ClientMetadataController controller(options);
        controller.setSnapshot(snapshot(clock));
        expect(controller.notices().size() == 1 && controller.dismissalError() != "none", "invalid persistence never suppresses authenticated notice");
        expect(controller.dismissNotice("synthetic_notice", "9223372036854775807") && controller.notices().isEmpty(), "memory dismissal remains available");
    };
    runInvalid(QByteArray(65537, 'x'));
    runInvalid("[dismissals]\nsize=257\n");
    runInvalid("[dismissals]\nsize=garbage\n");
    runInvalid("[dismissals]\nsize=1\n1\\audience=invalid\n1\\id=synthetic_notice\n1\\revision=1\n");
    auto options = clock.options();
    options.dismissalSettingsPath = directory.path();
    ClientMetadataController unreadable(options);
    unreadable.setSnapshot(snapshot(clock));
    expect(unreadable.dismissalError() == "settings_read_failed" && unreadable.notices().size() == 1, "directory is an unreadable ini");
    options.dismissalSettingsPath = directory.filePath("parent-file/dismissals.ini");
    QFile parent(directory.filePath("parent-file"));
    expect(parent.open(QIODevice::WriteOnly), "synthetic path blocker");
    parent.close();
    ClientMetadataController writeFailed(options);
    writeFailed.setSnapshot(snapshot(clock));
    expect(writeFailed.dismissNotice("synthetic_notice", "9223372036854775807") &&
        writeFailed.dismissalError() == "settings_write_failed" && writeFailed.notices().isEmpty(), "write failure stays cosmetic and fixed");
}

void dismissalMemoryHasABoundedCapacity()
{
    Clock clock;
    ClientMetadataController controller(clock.options());
    for (std::uint64_t revision = 1; revision <= 257; ++revision) {
        controller.setSnapshot(snapshot(clock, revision));
        expect(controller.dismissNotice("synthetic_notice", QString::number(revision)), "bounded memory dismissal");
    }
    controller.setSnapshot(snapshot(clock, 1));
    expect(controller.notices().size() == 1, "oldest dismissal evicted after capacity");
    controller.setSnapshot(snapshot(clock, 2));
    expect(controller.notices().isEmpty(), "recent bounded dismissal retained");
}

void invalidLinksAndOpenerExceptionsFailClosed()
{
    Clock clock;
    int calls = 0;
    auto options = clock.options();
    options.actionOriginAllowed = [](std::string_view) { return true; };
    options.openUrl = [&](const QUrl&) { ++calls; return true; };
    ClientMetadataController controller(options);
    for (const std::string url : {"http://example.com/", "https://example.com:443/", "https://user@example.com/",
            "https://127.0.0.1/", "https://[::1]/", "https://example.com/#fragment", "https://EXAMPLE.com/",
            "https://example.com\\evil", "https://example.com.evil/", "https://example.com/\n"}) {
        auto state = snapshot(clock);
        state.notices.value->notices.front().action->url = url;
        controller.setSnapshot(state);
        expect(!controller.openNoticeAction("synthetic_notice", "9223372036854775807") && calls == 0, "unsafe/mismatched URL rejected before opener");
    }
    options.openUrl = [](const QUrl&) -> bool { throw std::runtime_error("synthetic opener failure"); };
    ClientMetadataController throwing(options);
    throwing.setSnapshot(snapshot(clock));
    expect(!throwing.openNoticeAction("synthetic_notice", "9223372036854775807"), "opener exceptions cannot escape");
    options.openUrl = {};
    ClientMetadataController noOpener(options);
    noOpener.setSnapshot(snapshot(clock));
    expect(!noOpener.openNoticeAction("synthetic_notice", "9223372036854775807"), "default opener never launches a browser");
}

void resourceErrorsAndReportSignalsAreAllowlisted()
{
    Clock clock;
    int opened = 0;
    auto options = clock.options();
    options.actionOriginAllowed = [](std::string_view) { return true; };
    options.openUrl = [&](const QUrl&) { ++opened; return true; };
    ClientMetadataController controller(options);
    auto state = snapshot(clock);
    state.notices.cacheError = devour::profile::ManifestCacheError::WriteFailure;
    state.status.apiError = devour::client::ClientApiError::TransportFailure;
    controller.setSnapshot(state);
    expect(controller.notices().size() == 1 && controller.noticesError() == "cache_failure" &&
        controller.statusError() == "api_failure", "errors are independent fixed codes and authenticated text stays visible");
    expect(!controller.openNoticeAction("synthetic_notice", "9223372036854775807") && opened == 0, "cache failure cannot authorize a click");
    int reports = 0;
    QObject::connect(&controller, &ClientMetadataController::reportRequested,
        [&](ClientMetadataController::Resource) { ++reports; });
    controller.requestReport(ClientMetadataController::Resource::Notices);
    controller.requestReport(ClientMetadataController::Resource::Status);
    controller.requestReport(static_cast<ClientMetadataController::Resource>(999));
    expect(reports == 2, "typed report request only, no diagnostics upload");
}

void timerPublishesWindowAndEnvelopeExpiry()
{
    Clock clock;
    auto state = snapshot(clock);
    state.notices.value->expiresAt = clock.wall + 30ms;
    state.notices.value->notices.front().startsAt = clock.wall + 10ms;
    state.notices.value->notices.front().endsAt = clock.wall + 20ms;
    state.notices.freshnessDeadline = clock.steady + 30ms;
    state.noticeEndDeadlines.front().deadline = clock.steady + 20ms;
    state.status.value.reset();
    ClientMetadataController controller(clock.options());
    int changes = 0;
    QObject::connect(&controller, &ClientMetadataController::changed, [&] { ++changes; });
    controller.setSnapshot(state);
    expect(controller.notices().isEmpty(), "not started yet");
    clock.wall += 10ms;
    clock.steady += 10ms;
    waitFor(25);
    expect(controller.notices().size() == 1 && changes >= 2, "timer announces start boundary");
    const auto changesBeforeEnd = changes;
    clock.wall += 10ms;
    clock.steady += 10ms;
    waitFor(25);
    expect(controller.notices().isEmpty() && changes > changesBeforeEnd, "timer announces end boundary");
    const auto changesBeforeExpiry = changes;
    clock.wall += 10ms;
    clock.steady += 10ms;
    waitFor(25);
    expect(controller.noticesError() == "expired" && changes > changesBeforeExpiry, "timer announces envelope expiry");
}

void authoritativeEmptyIsNotAViewError() {
    Clock clock;
    ClientMetadataController controller(clock.options());
    ClientMetadataSnapshot empty;
    empty.locale="ru";
    empty.notices.empty=true; empty.notices.fresh=true;
    empty.notices.freshnessDeadline=clock.steady+30min;
    empty.status.empty=true; empty.status.fresh=true;
    empty.status.freshnessDeadline=clock.steady+30min;
    controller.setSnapshot(empty);
    expect(controller.notices().isEmpty() && controller.services().size()==10 &&
        controller.noticesError()=="none" && controller.statusError()=="none",
        "authoritative empty publications were presented as errors");
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication application(argc, argv);
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"authoritative empty is not a view error", authoritativeEmptyIsNotAViewError},
        {"exact revision and typed bounded rows", exactRevisionAndTypedRows},
        {"click rechecks current authority and revision", clickRechecksCurrentAuthorityAndRevision},
        {"absolute deadline and getter expiry", absoluteDeadlineAndExpiryAreCheckedByGetters},
        {"notice target window and locale", noticeTargetWindowAndLocaleAreRechecked},
        {"row expiry never revives after wall rollback", rowEndDeadlineCannotReviveAfterWallRollback},
        {"status age future and missing authority", statusAgingNeverCarriesAHealthyState},
        {"dismissal scope and exact revision", dismissalScopeAndRevisionAreExact},
        {"explicit temporary ini restart", explicitTemporaryIniRoundTripContainsOnlyIdentifiers},
        {"settings bounds corruption and cosmetic failures", malformedOversizedAndWriteFailureAreCosmetic},
        {"bounded dismissal memory", dismissalMemoryHasABoundedCapacity},
        {"unsafe links and opener exceptions", invalidLinksAndOpenerExceptionsFailClosed},
        {"fixed resource errors and typed report signals", resourceErrorsAndReportSignalsAreAllowlisted},
        {"window and envelope expiry timer", timerPublishesWindowAndEnvelopeExpiry},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
