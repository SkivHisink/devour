#include "app/ClientUpdateDiscoveryController.h"

#include <QFileInfo>
#include <QCryptographicHash>
#include <QLockFile>
#include <QMetaObject>
#include <QSettings>
#include <algorithm>
#include <array>
#include <charconv>

namespace devour::app {
namespace {
using namespace std::chrono_literals;
constexpr auto DailyInterval = 24h;

std::optional<std::array<unsigned, 4>> versionParts(const std::string_view text)
{
    std::array<unsigned, 4> parts{};
    std::size_t start = 0;
    unsigned count = 0;
    while (start < text.size() && count < parts.size()) {
        const auto dot = text.find('.', start);
        const auto end = dot == std::string_view::npos ? text.size() : dot;
        if (end == start) return std::nullopt;
        const auto result = std::from_chars(text.data() + start, text.data() + end, parts[count++]);
        if (result.ec != std::errc{} || result.ptr != text.data() + end) return std::nullopt;
        if (dot == std::string_view::npos) return count >= 3 ? std::optional(parts) : std::nullopt;
        start = dot + 1;
    }
    return std::nullopt;
}

bool sameSource(const std::optional<client::PolicyUpdateFeed>& left,
    const std::optional<client::PolicyUpdateFeed>& right)
{
    if (!left || !right) return !left && !right;
    return left->url == right->url && left->pageUrl == right->pageUrl &&
        left->redirectOrigins == right->redirectOrigins;
}

class CapturedClock final : public profile::IWallClock {
public:
    explicit CapturedClock(std::chrono::system_clock::time_point value) : value_(value) {}
    std::chrono::system_clock::time_point now() const override { return value_; }
private:
    std::chrono::system_clock::time_point value_;
};
} // namespace

ClientUpdateDiscoveryController::ClientUpdateDiscoveryController(
    ClientUpdateDiscoveryOptions options, QObject* parent)
    : QObject(parent), options_(std::move(options))
{
    if (!options_.wallNow) options_.wallNow = [] { return std::chrono::system_clock::now(); };
    if (!options_.steadyNow) options_.steadyNow = [] { return std::chrono::steady_clock::now(); };
    if (!options_.fetch) options_.fetch = fetchQtUpdateFeed;
    timer_.setSingleShot(true);
    timer_.setTimerType(Qt::PreciseTimer);
    connect(&timer_, &QTimer::timeout, this, &ClientUpdateDiscoveryController::checkDue);
    settingsHealthy_ = loadAttempt();
}

ClientUpdateDiscoveryController::~ClientUpdateDiscoveryController()
{
    timer_.stop();
    worker_.request_stop();
    if (worker_.joinable()) worker_.join();
}

std::chrono::system_clock::time_point ClientUpdateDiscoveryController::wallNow() const
{ return options_.wallNow(); }

std::chrono::steady_clock::time_point ClientUpdateDiscoveryController::steadyNow() const
{ return options_.steadyNow(); }

bool ClientUpdateDiscoveryController::sourceFresh() const
{
    return source_.has_value() && wallNow() < policyExpiresAt_ && steadyNow() < policyDeadline_;
}

bool ClientUpdateDiscoveryController::available() const
{
    return networkAllowed_ && sourceFresh() && release_ && wallNow() < release_->expiresAt &&
        steadyNow() < releaseDeadline_;
}

QString ClientUpdateDiscoveryController::version() const
{ return available() ? QString::fromStdString(release_->version) : QString{}; }

bool ClientUpdateDiscoveryController::dailyBudgetAvailable() const
{
    return (!lastAttempt_ || wallNow() >= *lastAttempt_ + DailyInterval) &&
        (!nextAttemptSteady_ || steadyNow() >= *nextAttemptSteady_);
}

bool ClientUpdateDiscoveryController::loadAttempt()
{
    const QFileInfo info(options_.settingsPath);
    if (options_.settingsPath.isEmpty() || !info.isAbsolute() || info.isSymLink() ||
        (info.exists() && (!info.isFile() || info.size() > 16384))) {
        errorCode_ = QStringLiteral("settings_error");
        return false;
    }
    if (!info.exists()) return true;
    QSettings settings(options_.settingsPath, QSettings::IniFormat);
    const auto keys = settings.allKeys();
    bool schemaOk = false, timestampOk = false;
    const auto schema = settings.value(QStringLiteral("schema")).toUInt(&schemaOk);
    const auto seconds = settings.value(QStringLiteral("last_attempt_utc")).toLongLong(&timestampOk);
    const auto maximum = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::duration::max()).count() - 86400;
    if (settings.status() != QSettings::NoError || keys.size() < 2 || keys.size() > 66 ||
        !keys.contains(QStringLiteral("schema")) || !keys.contains(QStringLiteral("last_attempt_utc")) ||
        !schemaOk || schema != 1U || !timestampOk || seconds < 0 || seconds > maximum) {
        errorCode_ = QStringLiteral("settings_error");
        return false;
    }
    std::map<QString, ObservedRelease> records;
    for (const auto& key : keys) {
        if (key == QStringLiteral("schema") || key == QStringLiteral("last_attempt_utc")) continue;
        const auto parts = key.split(QLatin1Char('/'));
        if (parts.size() != 3 || parts[0] != QStringLiteral("observed") ||
            !client::isCanonicalUpdateSha256(parts[1].toStdString()) ||
            (parts[2] != QStringLiteral("sequence") && parts[2] != QStringLiteral("digest"))) {
            errorCode_ = QStringLiteral("settings_error");
            return false;
        }
        auto& record = records[parts[1]];
        if (parts[2] == QStringLiteral("sequence")) {
            bool valid = false;
            record.sequence = settings.value(key).toULongLong(&valid);
            if (!valid) record.sequence = 0;
        } else record.digest = settings.value(key).toString();
    }
    for (const auto& [scope, record] : records) {
        (void)scope;
        if (record.sequence <= client::BaselineUpdateReleaseSeq || record.sequence > client::MaxUpdateReleaseSeq ||
            !client::isCanonicalUpdateSha256(record.digest.toStdString())) {
            errorCode_ = QStringLiteral("settings_error");
            return false;
        }
    }
    observedReleases_ = std::move(records);
    const std::chrono::system_clock::time_point recorded{std::chrono::seconds(seconds)};
    if (!lastAttempt_ || recorded > *lastAttempt_) {
        lastAttempt_ = recorded;
        const auto remaining = std::clamp(recorded + DailyInterval - wallNow(),
            std::chrono::system_clock::duration::zero(),
            std::chrono::duration_cast<std::chrono::system_clock::duration>(DailyInterval));
        const auto deadline = steadyNow() + remaining;
        if (!nextAttemptSteady_ || deadline > *nextAttemptSteady_) nextAttemptSteady_ = deadline;
    }
    return true;
}

bool ClientUpdateDiscoveryController::reserveAttempt()
{
    // The file lock makes two app processes share the same request budget.
    // A missing/unwritable schedule never silently becomes memory-only polling.
    QLockFile lock(options_.settingsPath + QStringLiteral(".discovery-lock"));
    if (!lock.tryLock(0)) {
        errorCode_ = QStringLiteral("settings_error");
        settingsHealthy_ = false;
        settingsRetryAt_ = steadyNow() + 1h;
        return false;
    }
    settingsHealthy_ = loadAttempt();
    if (!settingsHealthy_ || !dailyBudgetAvailable()) return false;
    const auto now = wallNow();
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    const auto maximum = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::duration::max()).count() - 86400;
    if (seconds < 0 || seconds > maximum) {
        errorCode_ = QStringLiteral("clock_error");
        settingsHealthy_ = false;
        return false;
    }
    lastAttempt_ = now;
    nextAttemptSteady_ = steadyNow() + DailyInterval;
    QSettings settings(options_.settingsPath, QSettings::IniFormat);
    settings.setAtomicSyncRequired(true);
    settings.setValue(QStringLiteral("schema"), 1U);
    // Round up, so a restart cannot shorten the interval by a fractional second.
    settings.setValue(QStringLiteral("last_attempt_utc"),
        static_cast<qlonglong>(std::chrono::ceil<std::chrono::seconds>(now.time_since_epoch()).count()));
    settings.sync();
    settingsHealthy_ = settings.status() == QSettings::NoError;
    if (!settingsHealthy_) errorCode_ = QStringLiteral("settings_error");
    return settingsHealthy_;
}

QString ClientUpdateDiscoveryController::releaseScope() const
{
    if (!source_) return {};
    QByteArray text("devour-update-discovery-v1\0", 27);
    text.append(QByteArray::fromStdString(source_->url));
    text.append('\0');
    text.append(QByteArray::fromStdString(options_.expectedChannel));
    return QString::fromLatin1(QCryptographicHash::hash(text, QCryptographicHash::Sha256).toHex());
}

bool ClientUpdateDiscoveryController::rememberRelease(const client::UpdateReleaseManifest& release)
{
    QLockFile lock(options_.settingsPath + QStringLiteral(".discovery-lock"));
    if (!lock.tryLock(0)) {
        settingsRetryAt_ = steadyNow() + 1h;
        settingsHealthy_ = false;
        errorCode_ = QStringLiteral("settings_error");
        return false;
    }
    if (!loadAttempt()) {
        settingsHealthy_ = false;
        errorCode_ = QStringLiteral("settings_error");
        return false;
    }
    const auto scope = releaseScope();
    const auto digest = QString::fromLatin1(QByteArray(
        reinterpret_cast<const char*>(release.canonicalUnsignedSha256.data()),
        static_cast<qsizetype>(release.canonicalUnsignedSha256.size())).toHex());
    const auto found = observedReleases_.find(scope);
    if (found != observedReleases_.end() && (release.releaseSeq < found->second.sequence ||
        (release.releaseSeq == found->second.sequence && digest != found->second.digest))) {
        errorCode_ = QStringLiteral("verification_failed");
        return false;
    }
    if (found != observedReleases_.end() && release.releaseSeq == found->second.sequence) return true;
    if (found == observedReleases_.end() && observedReleases_.size() >= 32U) {
        settingsHealthy_ = false;
        errorCode_ = QStringLiteral("settings_error");
        return false;
    }
    QSettings settings(options_.settingsPath, QSettings::IniFormat);
    settings.setAtomicSyncRequired(true);
    const auto prefix = QStringLiteral("observed/") + scope + QLatin1Char('/');
    settings.setValue(prefix + QStringLiteral("sequence"), static_cast<qulonglong>(release.releaseSeq));
    settings.setValue(prefix + QStringLiteral("digest"), digest);
    settings.sync();
    settingsHealthy_ = settings.status() == QSettings::NoError;
    if (!settingsHealthy_) {
        errorCode_ = QStringLiteral("settings_error");
        return false;
    }
    observedReleases_[scope] = {release.releaseSeq, digest};
    return true;
}

void ClientUpdateDiscoveryController::clearOffer()
{ release_.reset(); }

void ClientUpdateDiscoveryController::setSource(std::optional<client::PolicyUpdateFeed> source,
    std::string canonicalDeviceId, const std::chrono::system_clock::time_point policyExpiresAt,
    const std::chrono::steady_clock::time_point freshnessDeadline, const bool networkAllowed)
{
    if (options_.trustedUpdateKeys.empty() || !versionParts(options_.installedVersion) ||
        !client::isSupportedUpdateChannel(options_.expectedChannel) ||
        !client::isCanonicalUpdateUuid(canonicalDeviceId) ||
        (source && !isValidUpdateFeedSource(*source))) source.reset();
    const bool identityChanged = !sameSource(source_, source) || deviceId_ != canonicalDeviceId;
    if (identityChanged || (networkAllowed_ && !networkAllowed)) {
        ++generation_;
        worker_.request_stop();
    }
    if (identityChanged) clearOffer();
    source_ = std::move(source);
    deviceId_ = std::move(canonicalDeviceId);
    policyExpiresAt_ = policyExpiresAt;
    policyDeadline_ = freshnessDeadline;
    networkAllowed_ = networkAllowed;
    checkDue();
}

void ClientUpdateDiscoveryController::schedule()
{
    timer_.stop();
    if (!sourceFresh()) return;
    const auto wall = wallNow();
    const auto steady = steadyNow();
    auto delay = std::chrono::duration_cast<std::chrono::milliseconds>(DailyInterval);
    const auto narrow = [&](const auto remaining) {
        delay = (std::min)(delay, std::chrono::ceil<std::chrono::milliseconds>(remaining));
    };
    narrow(policyExpiresAt_ - wall);
    narrow(policyDeadline_ - steady);
    if (release_) {
        narrow(release_->expiresAt - wall);
        narrow(releaseDeadline_ - steady);
    }
    if (networkAllowed_ && settingsRetryAt_) narrow(*settingsRetryAt_ - steady);
    if (networkAllowed_ && settingsHealthy_ && !busy_) {
        auto cooldown = std::chrono::milliseconds::zero();
        if (lastAttempt_) cooldown = (std::max)(cooldown,
            std::chrono::ceil<std::chrono::milliseconds>(*lastAttempt_ + DailyInterval - wall));
        if (nextAttemptSteady_) cooldown = (std::max)(cooldown,
            std::chrono::ceil<std::chrono::milliseconds>(*nextAttemptSteady_ - steady));
        narrow(cooldown);
    }
    timer_.start(static_cast<int>((std::max)(1ms, delay).count()));
}

void ClientUpdateDiscoveryController::checkDue()
{
    if (settingsRetryAt_ && steadyNow() >= *settingsRetryAt_) {
        settingsRetryAt_.reset();
        settingsHealthy_ = loadAttempt();
    }
    if (release_ && (wallNow() >= release_->expiresAt || steadyNow() >= releaseDeadline_)) clearOffer();
    if (!sourceFresh() || !networkAllowed_ || !settingsHealthy_ || busy_ ||
        !dailyBudgetAvailable() || !reserveAttempt()) {
        emit changed();
        schedule();
        return;
    }
    if (worker_.joinable()) worker_.join();
    busy_ = true;
    errorCode_ = QStringLiteral("none");
    const auto source = *source_;
    const auto generation = generation_;
    const auto authorityExpiresAt = policyExpiresAt_;
    const auto authorityDeadline = policyDeadline_;
    const auto fetch = options_.fetch;
    worker_ = std::jthread([this, source, generation, authorityExpiresAt, authorityDeadline, fetch]
        (std::stop_token stop) {
        UpdateFeedFetchResult result;
        try { result = fetch(source, stop); }
        catch (...) { result.errorCode = QStringLiteral("network_error"); }
        QMetaObject::invokeMethod(this,
            [this, generation, authorityExpiresAt, authorityDeadline, result = std::move(result)]() mutable {
                finish(generation, authorityExpiresAt, authorityDeadline, std::move(result));
            }, Qt::QueuedConnection);
    });
    emit changed();
    schedule();
}

void ClientUpdateDiscoveryController::finish(const quint64 generation,
    const std::chrono::system_clock::time_point authorityExpiresAt,
    const std::chrono::steady_clock::time_point authorityDeadline, UpdateFeedFetchResult result)
{
    busy_ = false;
    if (generation != generation_ || !sourceFresh() || !networkAllowed_ ||
        wallNow() >= authorityExpiresAt || steadyNow() >= authorityDeadline) {
        emit changed();
        schedule();
        return;
    }
    if (result.errorCode != QStringLiteral("none")) {
        errorCode_ = QStringLiteral("network_error");
    } else {
        const auto now = wallNow();
        const CapturedClock clock(now);
        client::UpdateReleaseTrustPolicy policy;
        policy.expectedChannel = options_.expectedChannel;
        policy.installedVersion = options_.installedVersion;
        policy.policyRolloutAllowed = true;
        policy.rolloutDeviceId = deviceId_;
        policy.trustedUpdateKeys = options_.trustedUpdateKeys;
        try {
            const client::UpdateReleaseTrustService trust(std::move(policy), clock);
            auto accepted = trust.accept(result.document);
            const auto current = versionParts(options_.installedVersion);
            const auto candidate = accepted.accepted() ? versionParts(accepted.manifest->version) : std::nullopt;
            if (!accepted.accepted()) {
                errorCode_ = QStringLiteral("verification_failed");
            } else if (!rememberRelease(*accepted.manifest)) {
                clearOffer();
            } else if (!current || !candidate || *candidate <= *current) {
                clearOffer();
                errorCode_ = QStringLiteral("none");
            } else {
                // Rechecking one immutable release must not extend its lease
                // after wall-clock adjustment or a repeated policy projection.
                if (!release_ || release_->canonicalUnsignedSha256 != accepted.manifest->canonicalUnsignedSha256) {
                    releaseDeadline_ = steadyNow() + (accepted.manifest->expiresAt - now);
                }
                release_ = std::move(accepted.manifest);
                errorCode_ = QStringLiteral("none");
            }
        } catch (...) {
            errorCode_ = QStringLiteral("verification_failed");
        }
    }
    emit changed();
    schedule();
}

bool ClientUpdateDiscoveryController::openReleasePage()
{
    if (!available() || !options_.openUrl || !isSafeUpdateFeedUrl(source_->pageUrl)) return false;
    try { return options_.openUrl(QUrl(QString::fromStdString(source_->pageUrl), QUrl::StrictMode)); }
    catch (...) { return false; }
}

} // namespace devour::app
