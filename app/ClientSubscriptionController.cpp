#include "app/ClientSubscriptionController.h"

#include "app/ClientLifecycleController.h"

#include <QDateTime>
#include <QLocale>
#include <QScopedValueRollback>

#include <algorithm>
#include <limits>
#include <type_traits>
#include <utility>

namespace devour::app {
namespace {

using Clock = std::chrono::system_clock;
using Stage = client::SubscriptionReminderStage;

QDateTime date(const Clock::time_point value)
{
    return QDateTime::fromSecsSinceEpoch(std::chrono::duration_cast<std::chrono::seconds>(value.time_since_epoch()).count(), Qt::UTC);
}

QString codeText(const std::string_view code)
{
    return QString::fromLatin1(code.data(), static_cast<qsizetype>(code.size()));
}

bool validLocale(const QString& locale)
{
    return locale == QStringLiteral("ru") || locale == QStringLiteral("en") || locale == QStringLiteral("zh") ||
        locale == QStringLiteral("fr") || locale == QStringLiteral("de");
}

// Native deadline subtraction can overflow across opposite clock extremes.
// Use ordered unsigned ticks, whole seconds and a subsecond remainder; only
// the already bounded remainder is converted back to a signed duration.
template <typename Duration>
std::chrono::milliseconds boundedTickDelay(const std::uint64_t ticks)
{
    constexpr auto maximum = static_cast<std::uint64_t>((std::numeric_limits<int>::max)() - 1);
    constexpr auto ticksPerSecond = std::chrono::duration_cast<Duration>(std::chrono::seconds{1}).count();
    static_assert(ticksPerSecond > 0);
    const auto seconds = ticks / static_cast<std::uint64_t>(ticksPerSecond);
    if (seconds > maximum / 1000U) return std::chrono::milliseconds{maximum};
    const auto remainder = ticks % static_cast<std::uint64_t>(ticksPerSecond);
    const auto milliseconds = seconds * 1000U + static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(Duration{static_cast<typename Duration::rep>(remainder)}).count());
    return std::chrono::milliseconds{(std::min)(maximum, milliseconds)};
}

template <typename ClockType, typename Duration>
std::optional<std::chrono::milliseconds> futureDelay(
    const std::chrono::time_point<ClockType, Duration> deadline,
    const std::chrono::time_point<ClockType, Duration> now,
    const std::chrono::hours before = std::chrono::hours{0})
{
    static_assert(std::is_integral_v<typename Duration::rep>);
    if (deadline <= now) return {};
    const auto ticks = static_cast<std::uint64_t>(deadline.time_since_epoch().count()) -
        static_cast<std::uint64_t>(now.time_since_epoch().count());
    const auto offset = static_cast<std::uint64_t>(std::chrono::duration_cast<Duration>(before).count());
    if (ticks <= offset) return {};
    return boundedTickDelay<Duration>(ticks - offset);
}

QString claimError(const SubscriptionNotificationClaim claim)
{
    switch (claim) {
    case SubscriptionNotificationClaim::Busy: return QStringLiteral("ledger_busy");
    case SubscriptionNotificationClaim::Unavailable: return QStringLiteral("ledger_unavailable");
    case SubscriptionNotificationClaim::InvalidRecord: return QStringLiteral("ledger_invalid");
    case SubscriptionNotificationClaim::StorageFailure: return QStringLiteral("ledger_failure");
    case SubscriptionNotificationClaim::Full: return QStringLiteral("ledger_full");
    case SubscriptionNotificationClaim::Claimed:
    case SubscriptionNotificationClaim::AlreadyClaimed: return QStringLiteral("none");
    }
    return QStringLiteral("ledger_failure");
}

} // namespace

ClientSubscriptionController::ClientSubscriptionController(ClientSubscriptionControllerOptions options, QObject* parent)
    : QObject(parent), options_(std::move(options))
{
    const auto language = QLocale().name().left(2).toLower();
    if (validLocale(language)) locale_ = language;
    expiryTimer_.setSingleShot(true);
    expiryTimer_.setTimerType(Qt::PreciseTimer);
    connect(&expiryTimer_, &QTimer::timeout, this, [this] {
        emit changed();
        reevaluateNotifications();
        // Root owns the coalesced/backoff refresh. An expired immutable
        // snapshot has no future deadline, so it cannot busy-spin UI/network.
        if (snapshot_.signedValue && !signedFresh()) refresh();
        scheduleExpiry();
    });
}

ClientSubscriptionController::ClientSubscriptionController(ClientLifecycleController& lifecycle,
    ClientSubscriptionControllerOptions options, QObject* parent)
    : ClientSubscriptionController(std::move(options), parent)
{
    lifecycle_ = &lifecycle;
    attached_ = true;
    connect(&lifecycle, &ClientLifecycleController::subscriptionChanged,
        this, &ClientSubscriptionController::synchronizeLifecycle);
    connect(&lifecycle, &ClientLifecycleController::changed, this, [this] {
        if (!lifecycle_) return;
        // Old runtimes publish only informational schema1 through changed().
        // Signed-enabled runtimes use their dedicated signal; generic events
        // can only fence/reset a changed account/device scope here.
        if (!lifecycle_->subscriptionRefreshEnabled() ||
            scope_.opaqueAccountScope != lifecycle_->subscriptionAccountScope() ||
            scope_.canonicalAudience != lifecycle_->subscriptionAudience() ||
            scope_.generation != lifecycle_->subscriptionGeneration()) synchronizeLifecycle();
    });
    synchronizeLifecycle();
}

Clock::time_point ClientSubscriptionController::wallNow() const noexcept
{
    try { return options_.wallNow ? options_.wallNow() : Clock::now(); }
    catch (...) { return Clock::time_point::max(); }
}

std::chrono::steady_clock::time_point ClientSubscriptionController::steadyNow() const noexcept
{
    try { return options_.steadyNow ? options_.steadyNow() : std::chrono::steady_clock::now(); }
    catch (...) { return std::chrono::steady_clock::time_point::max(); }
}

bool ClientSubscriptionController::currentScope() const
{
    if (scope_.canonicalAudience.empty() && snapshot_.provenance != SubscriptionProvenance::LegacyInformational) return false;
    if (!attached_) return true;
    return lifecycle_ && scope_.opaqueAccountScope == lifecycle_->subscriptionAccountScope() &&
        scope_.canonicalAudience == lifecycle_->subscriptionAudience() &&
        scope_.generation == lifecycle_->subscriptionGeneration();
}

bool ClientSubscriptionController::signedFresh() const
{
    return enabled_ && currentScope() && snapshot_.available && snapshot_.authenticated && snapshot_.freshSigned &&
        !snapshot_.capabilityUnavailable && snapshot_.provenance == SubscriptionProvenance::SignedSchema2 &&
        snapshot_.signedValue && !snapshot_.legacyValue && snapshot_.audience == scope_.canonicalAudience &&
        snapshot_.signedValue->audience == scope_.canonicalAudience &&
        snapshot_.cacheError == profile::ManifestCacheError::None &&
        snapshot_.trustError == client::SignedPolicyError::None &&
        snapshot_.freshnessDeadline && snapshot_.actionableDeadline &&
        steadyNow() < *snapshot_.freshnessDeadline && steadyNow() < *snapshot_.actionableDeadline &&
        snapshot_.signedValue->dataFreshAt(wallNow());
}

bool ClientSubscriptionController::actionable() const { return signedFresh(); }
bool ClientSubscriptionController::enabled() const noexcept { return enabled_; }
bool ClientSubscriptionController::busy() const noexcept { return busy_; }
QString ClientSubscriptionController::locale() const { return locale_; }
QString ClientSubscriptionController::notificationError() const { return notificationError_; }

bool ClientSubscriptionController::renewAvailable() const
{
    return actionable() && client::subscriptionRenewAllowed(*snapshot_.signedValue,
        scope_.canonicalAudience, wallNow(), true);
}

QString ClientSubscriptionController::error() const
{
    if (snapshot_.capabilityUnavailable) return QStringLiteral("capability_unavailable");
    if (snapshot_.trustError != client::SignedPolicyError::None) return QStringLiteral("verification_failed");
    if (snapshot_.cacheError != profile::ManifestCacheError::None && snapshot_.cacheError != profile::ManifestCacheError::NotFound)
        return QStringLiteral("cache_failure");
    if (snapshot_.apiError != client::ClientApiError::None || snapshot_.legacyApiError != client::ClientApiError::None)
        return QStringLiteral("api_failure");
    if (!enabled_ || !snapshot_.available) return QStringLiteral("unavailable");
    if (!currentScope()) return QStringLiteral("invalid_subscription");
    if (snapshot_.provenance == SubscriptionProvenance::LegacyInformational && snapshot_.legacyValue && !snapshot_.signedValue)
        return QStringLiteral("none");
    if (!snapshot_.authenticated || !snapshot_.signedValue || snapshot_.legacyValue ||
        snapshot_.audience != scope_.canonicalAudience || snapshot_.signedValue->audience != scope_.canonicalAudience ||
        !client::subscriptionActionExpiresAt(*snapshot_.signedValue)) return QStringLiteral("invalid_subscription");
    return signedFresh() ? QStringLiteral("none") : QStringLiteral("expired");
}

QVariantMap ClientSubscriptionController::subscription() const
{
    QVariantMap result{
        {QStringLiteral("available"), false}, {QStringLiteral("signed"), false},
        {QStringLiteral("fresh"), false}, {QStringLiteral("busy"), busy_},
        {QStringLiteral("graceUntil"), QVariant{}}, {QStringLiteral("asOf"), QVariant{}},
        {QStringLiteral("deviceLimit"), QVariant{}}, {QStringLiteral("entitlementState"), QStringLiteral("unknown")},
        {QStringLiteral("renewAvailable"), false}, {QStringLiteral("reminderStage"), QStringLiteral("none")},
        {QStringLiteral("error"), error()}, {QStringLiteral("notificationError"), notificationError_},
    };
    if (!enabled_ || !snapshot_.available || !currentScope()) return result;
    const bool signedData = snapshot_.authenticated && snapshot_.provenance == SubscriptionProvenance::SignedSchema2 &&
        snapshot_.signedValue && !snapshot_.legacyValue && snapshot_.audience == scope_.canonicalAudience &&
        snapshot_.signedValue->audience == scope_.canonicalAudience;
    const bool legacyData = snapshot_.provenance == SubscriptionProvenance::LegacyInformational &&
        snapshot_.legacyValue && !snapshot_.signedValue && snapshot_.legacyValue->available;
    if (!signedData && !legacyData) return result;
    QString title;
    std::uint64_t used = 0, deviceUsed = 0;
    std::optional<std::uint64_t> limit;
    if (signedData) {
        const auto& value = *snapshot_.signedValue;
        const auto localized = value.plan.titlesUtf8.find(locale_.toStdString());
        title = QString::fromStdString(localized == value.plan.titlesUtf8.end() ? value.plan.titleUtf8 : localized->second);
        used = value.traffic.usedBytes;
        deviceUsed = value.traffic.deviceUsedBytes;
        limit = value.traffic.limitBytes;
        result.insert(QStringLiteral("signed"), true);
        result.insert(QStringLiteral("fresh"), signedFresh());
        result.insert(QStringLiteral("stale"), !signedFresh());
        result.insert(QStringLiteral("expiresAt"), date(value.paidExpiresAt));
        result.insert(QStringLiteral("metadataExpiresAt"), date(value.metadataExpiresAt));
        result.insert(QStringLiteral("paidExpired"), wallNow() >= value.paidExpiresAt);
        result.insert(QStringLiteral("autoRenew"), value.autoRenew);
        if (value.graceUntil) result.insert(QStringLiteral("graceUntil"), date(*value.graceUntil));
        result.insert(QStringLiteral("asOf"), date(value.asOf));
        if (value.deviceLimit) result.insert(QStringLiteral("deviceLimit"), *value.deviceLimit);
        result.insert(QStringLiteral("entitlementState"), codeText(client::subscriptionEntitlementStateCode(value.entitlementState)));
        result.insert(QStringLiteral("renewAvailable"), renewAvailable());
        result.insert(QStringLiteral("reminderStage"), reminder().value(QStringLiteral("stage")));
    } else {
        const auto& value = *snapshot_.legacyValue;
        title = QString::fromStdString(value.title);
        for (const auto& [language, localized] : value.titles) if (QString::fromStdString(language) == locale_) title = QString::fromStdString(localized);
        used = value.usedBytes;
        deviceUsed = value.deviceUsedBytes;
        limit = value.limitBytes;
        result.insert(QStringLiteral("expiresAt"), QDateTime::fromSecsSinceEpoch(value.expiresAtUnixSeconds, Qt::UTC));
        result.insert(QStringLiteral("autoRenew"), value.autoRenew);
        result.insert(QStringLiteral("stale"), false);
    }
    result.insert(QStringLiteral("available"), true);
    result.insert(QStringLiteral("title"), title);
    result.insert(QStringLiteral("usedBytes"), static_cast<double>(used));
    result.insert(QStringLiteral("deviceUsedBytes"), static_cast<double>(deviceUsed));
    result.insert(QStringLiteral("unlimited"), !limit);
    result.insert(QStringLiteral("limitBytes"), limit ? static_cast<double>(*limit) : 0.0);
    result.insert(QStringLiteral("overLimit"), limit && used > *limit);
    result.insert(QStringLiteral("trafficFraction"), limit && *limit != 0U
        ? (std::min)(1.0, static_cast<double>(used) / static_cast<double>(*limit)) : 0.0);
    return result;
}

client::SubscriptionReminderEvaluation ClientSubscriptionController::reminderEvaluation() const
{
    if (!actionable()) return {.decision = client::SubscriptionReminderDecision::NotFresh};
    return client::evaluateSubscriptionReminder(*snapshot_.signedValue,
        {scope_.opaqueAccountScope, scope_.canonicalAudience, wallNow(), true});
}

QVariantMap ClientSubscriptionController::reminder() const
{
    const auto evaluation = reminderEvaluation();
    return {{QStringLiteral("available"), evaluation.candidate.has_value()},
        {QStringLiteral("stage"), evaluation.candidate
            ? codeText(client::subscriptionReminderStageCode(evaluation.candidate->key.stage)) : QStringLiteral("none")}};
}

void ClientSubscriptionController::synchronizeLifecycle()
{
    if (!lifecycle_) return;
    auto snapshot = lifecycle_->subscriptionSnapshot();
    if (!lifecycle_->subscriptionRefreshEnabled()) {
        snapshot = {};
        snapshot.provenance = SubscriptionProvenance::LegacyInformational;
        snapshot.legacyValue = lifecycle_->subscription();
        snapshot.available = snapshot.legacyValue && snapshot.legacyValue->available;
    }
    setSnapshot(std::move(snapshot),
        {lifecycle_->subscriptionAccountScope(), lifecycle_->subscriptionAudience(), lifecycle_->subscriptionGeneration()},
        lifecycle_->configured(), lifecycle_->signedSubscriptionBusy());
}

void ClientSubscriptionController::setSnapshot(ClientSubscriptionResourceSnapshot snapshot,
    SubscriptionControllerScope scope, const bool enabled, const bool busy)
{
    if (scope != scope_) notificationError_ = QStringLiteral("none");
    snapshot_ = std::move(snapshot);
    scope_ = std::move(scope);
    enabled_ = enabled;
    busy_ = busy;
    scheduleExpiry();
    emit changed();
    reevaluateNotifications();
}

void ClientSubscriptionController::setLocale(const QString& locale)
{
    if (!validLocale(locale) || locale_ == locale) return;
    locale_ = locale;
    emit changed();
    reevaluateNotifications();
}

void ClientSubscriptionController::refresh()
{
    if (lifecycle_) lifecycle_->refreshSignedSubscription();
}

bool ClientSubscriptionController::renewSubscription()
{
    if (!renewAvailable() || !options_.openUrl) return false;
    const QUrl url(QString::fromStdString(*snapshot_.signedValue->renewUrl), QUrl::StrictMode);
    if (!url.isValid()) return false;
    try { return options_.openUrl(url); } catch (...) { return false; }
}

void ClientSubscriptionController::notificationActivated() { emit focusRenewalRequested(); }

SubscriptionNotification ClientSubscriptionController::notificationFor(const client::SubscriptionReminderCandidate& candidate) const
{
    const auto paid = QLocale(locale_).toString(date(candidate.paidExpiresAt).toLocalTime(), QLocale::ShortFormat);
    if (candidate.key.stage == Stage::T3) return {candidate.key.stage, tr("Subscription expires soon"),
        tr("Your paid period ends on %1. You can renew it in the app.").arg(paid)};
    if (candidate.key.stage == Stage::T1) return {candidate.key.stage, tr("Subscription expires within a day"),
        tr("Your paid period ends on %1. Open the app to renew.").arg(paid)};
    if (candidate.entitlementState == client::SubscriptionEntitlementState::Grace && candidate.graceUntil) {
        const auto grace = QLocale(locale_).toString(date(*candidate.graceUntil).toLocalTime(), QLocale::ShortFormat);
        return {candidate.key.stage, tr("Paid period has ended"), tr("The paid period has ended. Grace period lasts until %1. Open the app to renew.").arg(grace)};
    }
    return {candidate.key.stage, tr("Paid period has ended"), tr("The paid period has ended. Open the app to view your subscription and renew.")};
}

void ClientSubscriptionController::reevaluateNotifications()
{
    if (evaluating_) return;
    QScopedValueRollback<bool> evaluationGuard(evaluating_, true);
    // Wake/availability/fake-clock callers must refresh checked UI bindings
    // even when no candidate remains after an authority boundary.
    emit changed();
    const auto evaluated = reminderEvaluation();
    if (!evaluated.candidate) return;
    const auto candidate = *evaluated.candidate;
    const auto scope = scope_;
    const auto version = snapshot_.signedValue->version;
    const auto stillCurrent = [&] {
        if (scope != scope_ || !actionable() || snapshot_.signedValue->version != version) return false;
        const auto now = reminderEvaluation();
        return now.candidate && now.candidate->key == candidate.key;
    };
    const auto setError = [this](const QString& error) {
        if (notificationError_ == error) return;
        notificationError_ = error;
        emit changed();
    };
    try {
        if (!options_.notificationsAvailable || !options_.notify || !options_.notificationsAvailable()) {
            setError(QStringLiteral("notifications_unavailable"));
            return;
        }
        if (!stillCurrent()) return;
        if (!options_.ledgerForScope) { setError(QStringLiteral("ledger_unavailable")); return; }
        const auto ledger = options_.ledgerForScope(scope);
        if (!ledger) { setError(QStringLiteral("ledger_unavailable")); return; }
        if (!stillCurrent() || !options_.notificationsAvailable()) return;
        const auto claim = ledger->claim(candidate.key);
        if (claim == SubscriptionNotificationClaim::AlreadyClaimed) return;
        if (claim != SubscriptionNotificationClaim::Claimed) { setError(claimError(claim)); return; }
        // Claim is intentionally retained after a failure/crash/scope change.
        // At most one notification may be lost; retry flooding is forbidden.
        if (!stillCurrent()) return;
        if (!options_.notificationsAvailable()) { setError(QStringLiteral("notifications_unavailable")); return; }
        const auto notification = notificationFor(candidate);
        const auto delivered = options_.notify(notification);
        if (scope != scope_) return;
        if (delivered == SubscriptionNotificationDelivery::Submitted) {
            setError(QStringLiteral("none"));
            emit notificationPrepared(notification);
        } else setError(delivered == SubscriptionNotificationDelivery::Unavailable
            ? QStringLiteral("notifications_unavailable") : QStringLiteral("notification_delivery_failed"));
    } catch (...) { if (scope == scope_) setError(QStringLiteral("notification_delivery_failed")); }
}

void ClientSubscriptionController::scheduleExpiry()
{
    expiryTimer_.stop();
    if (!enabled_ || !currentScope() || !snapshot_.signedValue || !snapshot_.authenticated) return;
    const auto wall = wallNow();
    const auto steady = steadyNow();
    auto delay = std::chrono::milliseconds::max();
    const auto considerWall = [&](const auto deadline, const std::chrono::hours before = std::chrono::hours{0}) {
        const auto next = futureDelay(deadline, wall, before);
        if (next) delay = (std::min)(delay, *next);
    };
    const auto considerSteady = [&](const auto deadline) {
        if (deadline) {
            const auto next = futureDelay(*deadline, steady);
            if (next) delay = (std::min)(delay, *next);
        }
    };
    considerWall(snapshot_.signedValue->metadataExpiresAt);
    considerWall(snapshot_.signedValue->paidExpiresAt);
    if (snapshot_.signedValue->graceUntil) considerWall(*snapshot_.signedValue->graceUntil);
    if (actionable()) {
        considerWall(snapshot_.signedValue->paidExpiresAt, std::chrono::hours{72});
        considerWall(snapshot_.signedValue->paidExpiresAt, std::chrono::hours{24});
    }
    considerSteady(snapshot_.freshnessDeadline);
    considerSteady(snapshot_.actionableDeadline);
    if (delay != std::chrono::milliseconds::max()) expiryTimer_.start(static_cast<int>((std::min)(delay.count() + 1,
        static_cast<std::chrono::milliseconds::rep>((std::numeric_limits<int>::max)()))));
}

} // namespace devour::app
