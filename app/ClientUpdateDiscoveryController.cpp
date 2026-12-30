#include "app/ClientUpdateDiscoveryController.h"

#include <QDir>
#include <QFileInfo>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QMetaObject>
#include <QSettings>
#include <QStandardPaths>
#include <algorithm>
#include <array>
#include <charconv>

namespace devour::app {
namespace {
using namespace std::chrono_literals;
constexpr auto DailyInterval = 24h;
// GitHub releases: a new version must not stay unnoticed for a day, and one
// failed request, usual right after boot, must not cost the whole interval.
constexpr auto GitHubInterval = 6h;
constexpr auto GitHubRetryInterval = 15min;
constexpr auto RequestedCheckGap = 10s;
constexpr auto GitHubOfferLifetime = 48h;
const client::PolicyUpdateFeed GitHubReleaseSource{
    .url = "https://api.github.com/repos/SkivHisink/devour/releases/latest",
    .pageUrl = "https://github.com/SkivHisink/devour/releases",
    .redirectOrigins = {},
};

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

std::optional<std::array<unsigned, 4>> stableVersion(const std::string_view text)
{
    if (std::ranges::count(text, '.') != 2) return std::nullopt;
    const auto parts = versionParts(text);
    if (!parts) return std::nullopt;
    const auto canonical = std::to_string((*parts)[0]) + '.' + std::to_string((*parts)[1]) + '.' +
        std::to_string((*parts)[2]);
    return text == canonical ? parts : std::nullopt;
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
    options_.checkGitHubReleases = options_.checkGitHubReleases && options_.trustedUpdateKeys.empty() &&
        stableVersion(options_.installedVersion).has_value();
    networkAllowed_ = options_.checkGitHubReleases;
    settingsHealthy_ = loadAttempt();
    if (options_.checkGitHubReleases) schedule();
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
    return options_.checkGitHubReleases ||
        (source_.has_value() && wallNow() < policyExpiresAt_ && steadyNow() < policyDeadline_);
}

bool ClientUpdateDiscoveryController::available() const
{
    if (options_.checkGitHubReleases) {
        return githubOffer_ && wallNow() < githubOffer_->expiresAt && steadyNow() < githubOffer_->deadline;
    }
    return networkAllowed_ && sourceFresh() && release_ && wallNow() < release_->expiresAt &&
        steadyNow() < releaseDeadline_;
}

QString ClientUpdateDiscoveryController::version() const
{
    if (!available()) return {};
    return options_.checkGitHubReleases ? githubOffer_->version : QString::fromStdString(release_->version);
}

QString ClientUpdateDiscoveryController::checkState() const
{
    if (!options_.checkGitHubReleases) return {};
    if (checking_) return QStringLiteral("checking");
    // A saved offer stays on offer after a failed check, which still has to be
    // seen: nothing else tells that the version shown may not be the latest.
    if (checked_ && !lastCheckAnswered_) return QStringLiteral("failed");
    if (available()) return QStringLiteral("available");
    if (checked_) return QStringLiteral("current");
    return errorCode_ != QStringLiteral("none") ? QStringLiteral("failed") : QStringLiteral("idle");
}

bool ClientUpdateDiscoveryController::announcementPending() const
{
    const auto announced = stableVersion(announcedVersion_);
    return options_.checkGitHubReleases && announced && *announced > *stableVersion(options_.installedVersion) &&
        (!available() || *stableVersion(githubOffer_->version.toStdString()) < *announced);
}

std::chrono::seconds ClientUpdateDiscoveryController::attemptInterval() const
{
    if (!options_.checkGitHubReleases) return DailyInterval;
    return lastCheckSucceeded_ && !announcementPending() ? std::chrono::seconds(GitHubInterval)
                                                         : std::chrono::seconds(GitHubRetryInterval);
}

bool ClientUpdateDiscoveryController::attemptBudgetAvailable() const
{
    const auto now = wallNow();
    const auto interval = attemptInterval();
    // A GitHub check recorded in the future comes from a clock that was set
    // back since. The steady clock alone paces the next one.
    return (!lastAttempt_ || now >= *lastAttempt_ + interval ||
            (options_.checkGitHubReleases && now < *lastAttempt_)) &&
        (!lastAttemptSteady_ || steadyNow() >= *lastAttemptSteady_ + interval);
}

bool ClientUpdateDiscoveryController::loadAttempt()
{
    if (readAttempt()) return true;
    if (!options_.checkGitHubReleases) return false;
    // This file is only a schedule and a cached offer. One damaged by a power
    // loss is started afresh instead of ending update checks for good.
    const QFileInfo info(options_.settingsPath);
    if (options_.settingsPath.isEmpty() || !info.isAbsolute() || info.isSymLink() || !info.isFile() ||
        !QFile::remove(options_.settingsPath)) return false;
    githubOffer_.reset();
    errorCode_ = QStringLiteral("none");
    return readAttempt();
}

bool ClientUpdateDiscoveryController::readAttempt()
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
        if (options_.checkGitHubReleases &&
            (key == QStringLiteral("release_version") || key == QStringLiteral("release_checked_utc") ||
             key == QStringLiteral("release_asset/name") || key == QStringLiteral("release_asset/url") ||
             key == QStringLiteral("release_asset/size") || key == QStringLiteral("release_asset/digest"))) continue;
        const auto parts = key.split(QLatin1Char('/'));
        if (options_.checkGitHubReleases || parts.size() != 3 || parts[0] != QStringLiteral("observed") ||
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
    if (options_.checkGitHubReleases && !loadGitHubOffer(settings, seconds)) {
        errorCode_ = QStringLiteral("settings_error");
        return false;
    }
    const std::chrono::system_clock::time_point recorded{std::chrono::seconds(seconds)};
    if (!lastAttempt_ || recorded > *lastAttempt_) {
        lastAttempt_ = recorded;
        const auto age = std::clamp(wallNow() - recorded, std::chrono::system_clock::duration::zero(),
            std::chrono::duration_cast<std::chrono::system_clock::duration>(DailyInterval));
        const auto attempted = steadyNow() - age;
        if (!lastAttemptSteady_ || attempted > *lastAttemptSteady_) lastAttemptSteady_ = attempted;
    }
    return true;
}

bool ClientUpdateDiscoveryController::loadGitHubOffer(const QSettings& settings, const qlonglong attempt)
{
    const auto cached = settings.value(QStringLiteral("release_version"));
    const auto checkedUtc = settings.value(QStringLiteral("release_checked_utc"));
    if (!cached.isValid() && !checkedUtc.isValid()) {
        if (!unsavedAnswerUtc_ || attempt > *unsavedAnswerUtc_) githubOffer_.reset();
        return true;
    }
    bool timeOk = false;
    const auto seconds = checkedUtc.toLongLong(&timeOk);
    const auto candidate = stableVersion(cached.toString().toStdString());
    constexpr auto latest = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::duration::max() - GitHubOfferLifetime).count();
    if (!candidate || !timeOk || seconds < 0 || seconds > attempt || seconds > latest) return false;
    if (unsavedAnswerUtc_ && seconds <= *unsavedAnswerUtc_) return true;
    const auto checked = std::chrono::system_clock::time_point{std::chrono::seconds(seconds)};
    const auto expires = checked + GitHubOfferLifetime;
    if (*candidate <= *stableVersion(options_.installedVersion) || wallNow() >= expires) {
        githubOffer_.reset();
        return true;
    }
    const auto remaining = (std::min)(expires - wallNow(),
        std::chrono::duration_cast<std::chrono::system_clock::duration>(GitHubOfferLifetime));
    auto deadline = steadyNow() + remaining;
    if (githubOffer_ && githubOffer_->version == cached.toString() && githubOffer_->expiresAt == expires) {
        deadline = (std::min)(deadline, githubOffer_->deadline);
    }
    auto asset = validateGitHubAsset(options_.assetKind, cached.toString(),
        settings.value(QStringLiteral("release_asset/name")).toString(),
        settings.value(QStringLiteral("release_asset/url")).toString(),
        settings.value(QStringLiteral("release_asset/size")).toLongLong(),
        settings.value(QStringLiteral("release_asset/digest")).toString());
    githubOffer_ = GitHubOffer{cached.toString(), std::move(asset), expires, deadline};
    return true;
}

bool ClientUpdateDiscoveryController::reserveAttempt(const bool requested)
{
    // The file lock makes two app processes share the same request budget.
    // A missing/unwritable schedule never silently becomes memory-only polling.
    // Another process holds it for milliseconds: a person's own request waits.
    QLockFile lock(options_.settingsPath + QStringLiteral(".discovery-lock"));
    if (!lock.tryLock(requested ? 250 : 0)) {
        errorCode_ = QStringLiteral("settings_error");
        settingsHealthy_ = false;
        settingsRetryAt_ = steadyNow() + 1h;
        return false;
    }
    settingsHealthy_ = loadAttempt();
    if (!settingsHealthy_ || (!requested && !attemptBudgetAvailable())) return false;
    const auto now = wallNow();
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    const auto maximum = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::duration::max()).count() - 86400;
    if (seconds < 0 || seconds > maximum) {
        errorCode_ = QStringLiteral("clock_error");
        settingsHealthy_ = false;
        return false;
    }
    // The file keeps whole seconds, rounded up: compare with the same precision.
    const auto roundedSeconds = std::chrono::ceil<std::chrono::seconds>(now.time_since_epoch());
    const bool clockCorrected = options_.checkGitHubReleases && lastAttempt_ &&
        std::chrono::system_clock::time_point{roundedSeconds} < *lastAttempt_;
    lastAttempt_ = now;
    lastAttemptSteady_ = steadyNow();
    QSettings settings(options_.settingsPath, QSettings::IniFormat);
    settings.setAtomicSyncRequired(true);
    if (clockCorrected) {
        // Its offer carries the wrong time as well.
        settings.clear();
        githubOffer_.reset();
        unsavedAnswerUtc_.reset();
    }
    settings.setValue(QStringLiteral("schema"), 1U);
    // Round up, so a restart cannot shorten the interval by a fractional second.
    settings.setValue(QStringLiteral("last_attempt_utc"), static_cast<qlonglong>(roundedSeconds.count()));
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
    if (options_.checkGitHubReleases) return;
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

void ClientUpdateDiscoveryController::setAnnouncedVersion(const QString& version)
{
    const auto announced = version.toStdString();
    if (announced == announcedVersion_) return;
    announcedVersion_ = announced;
    if (announcementPending()) checkDue();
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
    if (options_.checkGitHubReleases) {
        if (available()) {
            narrow(githubOffer_->expiresAt - wall);
            narrow(githubOffer_->deadline - steady);
        }
    } else {
        narrow(policyExpiresAt_ - wall);
        narrow(policyDeadline_ - steady);
    }
    if (release_) {
        narrow(release_->expiresAt - wall);
        narrow(releaseDeadline_ - steady);
    }
    // One failed read or write of the schedule must not end automatic checks.
    if (networkAllowed_ && !settingsHealthy_ && !settingsRetryAt_) settingsRetryAt_ = steady + 1h;
    if (networkAllowed_ && settingsRetryAt_) narrow(*settingsRetryAt_ - steady);
    if (networkAllowed_ && settingsHealthy_ && !busy_) {
        auto cooldown = std::chrono::milliseconds::zero();
        const auto interval = attemptInterval();
        if (lastAttempt_ && !(options_.checkGitHubReleases && wall < *lastAttempt_)) cooldown = (std::max)(cooldown,
            std::chrono::ceil<std::chrono::milliseconds>(*lastAttempt_ + interval - wall));
        if (lastAttemptSteady_) cooldown = (std::max)(cooldown,
            std::chrono::ceil<std::chrono::milliseconds>(*lastAttemptSteady_ + interval - steady));
        narrow(cooldown);
    }
    timer_.start(static_cast<int>((std::max)(1ms, delay).count()));
}

void ClientUpdateDiscoveryController::checkDue()
{ startCheck(false); }

void ClientUpdateDiscoveryController::checkNow()
{
    if (!canCheck()) return;
    // The answer on screen is seconds old: repeated presses reuse it.
    if (checked_ && lastCheckSucceeded_ && lastAttemptSteady_ && steadyNow() < *lastAttemptSteady_ + RequestedCheckGap)
        return;
    settingsRetryAt_.reset();
    settingsHealthy_ = loadAttempt();
    checked_ = true;
    lastCheckSucceeded_ = false;
    lastCheckAnswered_ = false;
    startCheck(true);
}

void ClientUpdateDiscoveryController::startCheck(const bool requested)
{
    if (settingsRetryAt_ && steadyNow() >= *settingsRetryAt_) {
        settingsRetryAt_.reset();
        settingsHealthy_ = loadAttempt();
    }
    if (release_ && (wallNow() >= release_->expiresAt || steadyNow() >= releaseDeadline_)) clearOffer();
    if (!sourceFresh() || !networkAllowed_ || !settingsHealthy_ || busy_ ||
        (!requested && !attemptBudgetAvailable()) || !reserveAttempt(requested)) {
        emit changed();
        schedule();
        return;
    }
    if (worker_.joinable()) worker_.join();
    busy_ = true;
    checking_ = true;
    errorCode_ = QStringLiteral("none");
    const auto source = options_.checkGitHubReleases ? GitHubReleaseSource : *source_;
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
    checking_ = false;
    if (generation != generation_ || !sourceFresh() || !networkAllowed_ ||
        (!options_.checkGitHubReleases && (wallNow() >= authorityExpiresAt || steadyNow() >= authorityDeadline))) {
        emit changed();
        schedule();
        return;
    }
    lastCheckAnswered_ = false;
    if (result.errorCode != QStringLiteral("none")) {
        errorCode_ = QStringLiteral("network_error");
    } else if (options_.checkGitHubReleases) {
        finishGitHubCheck(result.document, true);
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
    checked_ = true;
    lastCheckSucceeded_ = errorCode_ == QStringLiteral("none");
    emit changed();
    schedule();
}

bool ClientUpdateDiscoveryController::rememberGitHubOffer(
    const QString& version, const std::optional<GitHubReleaseAsset>& asset)
{
    QLockFile lock(options_.settingsPath + QStringLiteral(".discovery-lock"));
    if (!lock.tryLock(250) || !loadAttempt()) return false;
    QSettings settings(options_.settingsPath, QSettings::IniFormat);
    settings.setAtomicSyncRequired(true);
    const auto checked = settings.value(QStringLiteral("last_attempt_utc"));
    settings.remove(QStringLiteral("release_asset"));
    if (asset) {
        settings.setValue(QStringLiteral("release_asset/name"), asset->name);
        settings.setValue(QStringLiteral("release_asset/url"), asset->url.toString());
        settings.setValue(QStringLiteral("release_asset/size"), asset->size);
        settings.setValue(QStringLiteral("release_asset/digest"),
            QStringLiteral("sha256:") + QString::fromLatin1(asset->sha256.toHex()));
    }
    if (version.isEmpty()) {
        settings.remove(QStringLiteral("release_version"));
        settings.remove(QStringLiteral("release_checked_utc"));
    } else {
        settings.setValue(QStringLiteral("release_version"), version);
        settings.setValue(QStringLiteral("release_checked_utc"), checked);
    }
    settings.sync();
    if (settings.status() != QSettings::NoError) return false;
    unsavedAnswerUtc_.reset();
    return loadGitHubOffer(settings, checked.toLongLong());
}

void ClientUpdateDiscoveryController::finishGitHubCheck(const std::string& document, const bool reserved)
{
    const auto data = QJsonDocument::fromJson(QByteArray::fromStdString(document)).object();
    const auto tag = data.value(QStringLiteral("tag_name")).toString();
    const auto candidate = tag.startsWith(QLatin1Char('v')) ? stableVersion(tag.mid(1).toStdString()) : std::nullopt;
    if (data.value(QStringLiteral("draft")) != QJsonValue(false) ||
        data.value(QStringLiteral("prerelease")) != QJsonValue(false) || !candidate) {
        errorCode_ = QStringLiteral("verification_failed");
        lastCheckAnswered_ = false;
        return;
    }
    lastCheckAnswered_ = true;
    const auto offeredVersion = *candidate > *stableVersion(options_.installedVersion) ? tag.mid(1) : QString{};
    std::optional<GitHubReleaseAsset> asset;
    if (!offeredVersion.isEmpty() && options_.assetKind != GitHubAssetKind::None) {
        const auto expected = githubAssetName(options_.assetKind, offeredVersion);
        bool seen = false;
        for (const auto& entry : data.value(QStringLiteral("assets")).toArray()) {
            const auto assetData = entry.toObject();
            if (assetData.value(QStringLiteral("name")).toString() != expected) continue;
            if (seen) {
                asset.reset();
                break;
            }
            seen = true;
            asset = validateGitHubAsset(options_.assetKind, offeredVersion, expected,
                assetData.value(QStringLiteral("browser_download_url")).toString(),
                assetData.value(QStringLiteral("size")).toInteger(),
                assetData.value(QStringLiteral("digest")).toString());
        }
    }
    if (reserved && rememberGitHubOffer(offeredVersion, asset)) {
        errorCode_ = QStringLiteral("none");
        return;
    }
    // The answer counts even if it cannot be saved: an offer it replaced or
    // withdrew must not be installed.
    if (reserved) errorCode_ = QStringLiteral("settings_error");
    const auto now = wallNow();
    unsavedAnswerUtc_ = std::chrono::ceil<std::chrono::seconds>(now.time_since_epoch()).count();
    githubOffer_.reset();
    if (!offeredVersion.isEmpty())
        githubOffer_ = GitHubOffer{offeredVersion, std::move(asset), now + GitHubOfferLifetime, steadyNow() + GitHubOfferLifetime};
}

bool ClientUpdateDiscoveryController::openReleasePage()
{
    if (!available() || !options_.openUrl) return false;
    const auto page = options_.checkGitHubReleases
        ? GitHubReleaseSource.pageUrl + "/tag/v" + githubOffer_->version.toStdString() : source_->pageUrl;
    if (!isSafeUpdateFeedUrl(page)) return false;
    try { return options_.openUrl(QUrl(QString::fromStdString(page), QUrl::StrictMode)); }
    catch (...) { return false; }
}

const GitHubReleaseAsset* ClientUpdateDiscoveryController::githubAsset() const
{
    if (!options_.checkGitHubReleases || !available() || !githubOffer_->asset) return nullptr;
    return &*githubOffer_->asset;
}

bool ClientUpdateDiscoveryController::canInstallMsi() const
{
    return options_.assetKind == GitHubAssetKind::WindowsMsi &&
        !options_.updatesDirectory.isEmpty() && options_.installMsi && githubAsset();
}

QString ClientUpdateDiscoveryController::directDownloadName() const
{
    const auto* asset = githubAsset();
    if (!asset || options_.assetKind == GitHubAssetKind::WindowsMsi) return {};
    return asset->name;
}

QString ClientUpdateDiscoveryController::installCommand() const
{
    const auto name = directDownloadName();
    if (options_.assetKind != GitHubAssetKind::LinuxDeb || name.isEmpty()) return {};
    const auto downloadDirectory = QStandardPaths::writableLocation(QStandardPaths::DownloadLocation);
    if (downloadDirectory.isEmpty()) return {};
    const auto path = QDir(downloadDirectory).absoluteFilePath(name);
    QString command = QStringLiteral("sudo apt install \"");
    for (const auto character : path) {
        // Bash also expands ! inside double quotes when history is enabled.
        if (character == QLatin1Char('!')) {
            command += QStringLiteral("\"'!'\"");
            continue;
        }
        if (QStringLiteral("\\\"$`").contains(character)) command += QLatin1Char('\\');
        command += character;
    }
    return command + QLatin1Char('"');
}

bool ClientUpdateDiscoveryController::openDirectDownload()
{
    const auto* asset = githubAsset();
    if (!asset || options_.assetKind == GitHubAssetKind::WindowsMsi || !options_.openUrl) return false;
    try { return options_.openUrl(asset->url); }
    catch (...) { return false; }
}

QString ClientUpdateDiscoveryController::updateStatus() const
{
    // The outcome belongs to the release it was for, not to a newer one.
    if ((!busy_ || checking_) && installVersion_ != version()) return {};
    switch (msiStatus_) {
    case GitHubMsiStatus::Idle: return {};
    case GitHubMsiStatus::Downloading: return QStringLiteral("downloading");
    case GitHubMsiStatus::Checking: return QStringLiteral("checking");
    case GitHubMsiStatus::Confirming: return QStringLiteral("confirming");
    case GitHubMsiStatus::DownloadFailed: return QStringLiteral("download_failed");
    case GitHubMsiStatus::InvalidFile: return QStringLiteral("invalid_file");
    case GitHubMsiStatus::Cancelled: return QStringLiteral("cancelled");
    case GitHubMsiStatus::LaunchFailed: return QStringLiteral("launch_failed");
    }
    return {};
}

void ClientUpdateDiscoveryController::installerExitExpired()
{
    if (quitting_ || !busy_ || msiStatus_ != GitHubMsiStatus::Confirming) return;
    busy_ = false;
    msiStatus_ = GitHubMsiStatus::LaunchFailed;
    updatePercent_ = 0;
    emit changed();
    schedule();
}

void ClientUpdateDiscoveryController::cancelForQuit()
{
    const std::lock_guard lock(handoffMutex_);
    quitting_ = true;
    worker_.request_stop();
}

void ClientUpdateDiscoveryController::startMsiUpdate()
{
    if (quitting_ || busy_ || !canInstallMsi()) return;
    busy_ = true;
    msiStatus_ = GitHubMsiStatus::Downloading;
    updatePercent_ = 0;
    // The offer can be hours old. Install the release that is the latest now,
    // not one that was superseded since.
    const auto fetch = options_.fetch;
    worker_ = std::jthread([this, fetch](std::stop_token stop) {
        UpdateFeedFetchResult result;
        try { result = fetch(GitHubReleaseSource, stop); }
        catch (...) { result.errorCode = QStringLiteral("network_error"); }
        QMetaObject::invokeMethod(this, [this, result = std::move(result)] { finishUpdateRefresh(result); },
            Qt::QueuedConnection);
    });
    emit changed();
}

void ClientUpdateDiscoveryController::finishUpdateRefresh(const UpdateFeedFetchResult& result)
{
    // Without an answer the verified offer on screen is still good. It keeps
    // its own check time, so this request does not extend its lifetime.
    if (!quitting_ && result.errorCode == QStringLiteral("none")) {
        finishGitHubCheck(result.document, reserveAttempt(true));
        checked_ = true;
        lastCheckSucceeded_ = errorCode_ == QStringLiteral("none");
    }
    if (!quitting_ && canInstallMsi()) {
        installOffer(*githubAsset());
        return;
    }
    // Withdrawn, or the latest release has no installer: nothing to download.
    busy_ = false;
    msiStatus_ = GitHubMsiStatus::Idle;
    emit changed();
    schedule();
}

void ClientUpdateDiscoveryController::installOffer(const GitHubReleaseAsset& offered)
{
    installVersion_ = version();
    worker_ = std::jthread([this, asset = offered](std::stop_token stop) {
        int lastPercent = -1;
        GitHubMsiStatus lastStatus = GitHubMsiStatus::Idle;
        const auto report = [this, &lastPercent, &lastStatus](GitHubMsiStatus state, int percent) {
            if (lastPercent == percent && lastStatus == state) return;
            lastPercent = percent;
            lastStatus = state;
            QMetaObject::invokeMethod(this, [this, state, percent] {
                msiStatus_ = state;
                updatePercent_ = percent;
                emit changed();
            }, Qt::QueuedConnection);
        };
        bool launched = false;
        const auto handoff = [this, stop](const std::function<bool()>& launch) {
            const std::lock_guard lock(handoffMutex_);
            return !stop.stop_requested() && launch();
        };
        try {
            launched = options_.installMsi(options_.updatesDirectory, asset, stop, report, handoff);
        } catch (...) {
            report(GitHubMsiStatus::LaunchFailed, 0);
        }
        QMetaObject::invokeMethod(this, [this, launched] {
            if (launched) {
                emit msiLaunched();
                return;
            }
            busy_ = false;
            emit changed();
            schedule();
        }, Qt::QueuedConnection);
    });
    emit changed();
}

} // namespace devour::app
