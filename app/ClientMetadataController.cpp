#include "app/ClientMetadataController.h"

#include "app/ClientLifecycleController.h"

#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSettings>
#include <QVariantMap>

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <utility>

namespace devour::app {
namespace {

constexpr qint64 MaximumSettingsBytes = 64 * 1024;
constexpr std::size_t MaximumDismissals = 256;
constexpr std::uint64_t MaximumRevision = 9223372036854775807ULL;

std::optional<std::uint64_t> revisionValue(const QString& value)
{
    const auto bytes = value.toLatin1();
    if (bytes.isEmpty() || bytes.size() > 19 || bytes.front() < '1' || bytes.front() > '9') return {};
    std::uint64_t revision = 0;
    const auto result = std::from_chars(bytes.constData(), bytes.constData() + bytes.size(), revision);
    if (result.ec != std::errc{} || result.ptr != bytes.constData() + bytes.size() ||
        revision == 0 || revision > MaximumRevision || QString::number(revision) != value) return {};
    return revision;
}

bool validId(const QString& value)
{
    static const QRegularExpression pattern(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$"));
    return pattern.match(value).hasMatch();
}

bool validAudience(const QString& value)
{
    static const QRegularExpression pattern(QStringLiteral(
        "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"));
    return pattern.match(value).hasMatch();
}

bool validLocale(const QString& value)
{
    return value == QStringLiteral("ru") || value == QStringLiteral("en") ||
        value == QStringLiteral("zh") || value == QStringLiteral("fr") || value == QStringLiteral("de");
}

// Validate again at the external-action boundary. This does not authorize an
// origin: only the current signed policy (or an offline injected test authority)
// can do that. In particular QUrl's tolerant repairs never authorize a URL.
std::optional<QUrl> actionUrl(const client::NoticeAction& action)
{
    const auto origin = client::noticeActionOrigin(action.url);
    if (!origin || *origin != action.origin) return {};
    const auto text = QString::fromLatin1(action.url.data(), static_cast<qsizetype>(action.url.size()));
    const QUrl url(text, QUrl::StrictMode);
    if (!url.isValid() || (QStringLiteral("https://") + url.host()).toStdString() != *origin) return {};
    return url;
}

template <typename Value>
QString resourceError(const ClientMetadataResourceSnapshot<Value>& resource, const bool fresh)
{
    if (resource.empty && resource.fresh && resource.apiError == client::ClientApiError::None) return QStringLiteral("none");
    if (resource.trustError != client::SignedPolicyError::None) return QStringLiteral("verification_failed");
    if (resource.cacheError != profile::ManifestCacheError::None) return QStringLiteral("cache_failure");
    if (resource.apiError != client::ClientApiError::None) return QStringLiteral("api_failure");
    if (resource.available && !fresh) return QStringLiteral("expired");
    if (!resource.available) return QStringLiteral("unavailable");
    return QStringLiteral("none");
}

} // namespace

ClientMetadataController::ClientMetadataController(ClientMetadataControllerOptions options, QObject* parent)
    : QObject(parent), options_(std::move(options))
{
    expiryTimer_.setSingleShot(true);
    expiryTimer_.setTimerType(Qt::PreciseTimer);
    connect(&expiryTimer_, &QTimer::timeout, this, [this] {
        emit changed();
        scheduleExpiry();
    });
    loadDismissals();
}

ClientMetadataController::ClientMetadataController(ClientLifecycleController& lifecycle,
    ClientMetadataControllerOptions options, QObject* parent)
    : ClientMetadataController(std::move(options), parent)
{
    lifecycle_ = &lifecycle;
    connect(&lifecycle, &ClientLifecycleController::metadataChanged,
        this, &ClientMetadataController::synchronizeLifecycle);
    // Policy changes can remove support authority without fetching notices.
    connect(&lifecycle, &ClientLifecycleController::changed, this, [this] { emit changed(); });
    synchronizeLifecycle();
}

std::chrono::system_clock::time_point ClientMetadataController::wallNow() const noexcept
{
    try { return options_.wallNow ? options_.wallNow() : std::chrono::system_clock::now(); }
    catch (...) { return std::chrono::system_clock::time_point::max(); }
}

std::chrono::steady_clock::time_point ClientMetadataController::steadyNow() const noexcept
{
    try { return options_.steadyNow ? options_.steadyNow() : std::chrono::steady_clock::now(); }
    catch (...) { return std::chrono::steady_clock::time_point::max(); }
}

bool ClientMetadataController::noticesFresh() const noexcept
{
    const auto& resource = snapshot_.notices;
    return enabled_ && resource.available && resource.fresh && resource.value &&
        resource.value->audience == snapshot_.audience &&
        resource.value->locale == snapshot_.locale && snapshot_.locale == locale_.toStdString() &&
        resource.freshnessDeadline && steadyNow() < *resource.freshnessDeadline &&
        resource.value->freshAt(wallNow());
}

bool ClientMetadataController::statusFresh() const noexcept
{
    const auto& resource = snapshot_.status;
    return enabled_ && resource.available && resource.fresh && resource.value &&
        resource.freshnessDeadline && steadyNow() < *resource.freshnessDeadline &&
        resource.value->freshAt(wallNow());
}

bool ClientMetadataController::actionAllowed(const client::ClientNotice& notice) const
{
    if (!noticesFresh() || !noticeEndFresh(notice) || !notice.action ||
        snapshot_.notices.trustError != client::SignedPolicyError::None ||
        snapshot_.notices.cacheError != profile::ManifestCacheError::None ||
        !actionUrl(*notice.action)) return false;
    try {
        if (lifecycle_) return lifecycle_->allowsNoticeAction(notice.action->origin);
        return options_.actionOriginAllowed && options_.actionOriginAllowed(notice.action->origin);
    } catch (...) { return false; }
}

QVariantList ClientMetadataController::notices() const
{
    QVariantList rows;
    if (!noticesFresh()) return rows;
    std::vector<const client::ClientNotice*> visible;
    for (const auto& notice : snapshot_.notices.value->notices) {
        if (noticeEndFresh(notice) && client::noticeVisible(*snapshot_.notices.value, notice, snapshot_.context, wallNow(), dismissals_))
            visible.push_back(&notice);
    }
    std::ranges::sort(visible, [](const auto* left, const auto* right) {
        if (left->severity != right->severity) return left->severity > right->severity;
        if (left->revision != right->revision) return left->revision > right->revision;
        return left->id < right->id;
    });
    for (const auto* notice : visible) {
        if (rows.size() == 64) break;
        rows.push_back(QVariantMap{
            {QStringLiteral("id"), QString::fromStdString(notice->id)},
            {QStringLiteral("revision"), QString::number(notice->revision)},
            {QStringLiteral("severity"), QString::fromLatin1(client::noticeSeverityCode(notice->severity).data(),
                static_cast<qsizetype>(client::noticeSeverityCode(notice->severity).size()))},
            {QStringLiteral("text"), QString::fromUtf8(notice->textUtf8.data(), static_cast<qsizetype>(notice->textUtf8.size()))},
            {QStringLiteral("actionAvailable"), actionAllowed(*notice)},
        });
    }
    return rows;
}

bool ClientMetadataController::noticeEndFresh(const client::ClientNotice& notice) const noexcept
{
    bool found = false;
    const auto now = steadyNow();
    for (const auto& end : snapshot_.noticeEndDeadlines) {
        if (end.audience != snapshot_.audience || end.id != notice.id || end.revision != notice.revision) continue;
        found = true;
        if (now >= end.deadline) return false;
    }
    return found;
}

QVariantList ClientMetadataController::services() const
{
    QVariantList rows;
    constexpr std::array protocols{"wireguard", "amneziawg", "vless", "hysteria2", "openvpn"};
    for (const char* role : {"entry", "exit"}) {
        for (const char* protocol : protocols) {
            const auto state = statusFresh() ? snapshot_.status.value->stateAt(role, protocol, wallNow())
                                            : client::ServiceState::Unknown;
            const auto code = client::serviceStateCode(state);
            rows.push_back(QVariantMap{
                {QStringLiteral("role"), QString::fromLatin1(role)},
                {QStringLiteral("protocol"), QString::fromLatin1(protocol)},
                {QStringLiteral("state"), QString::fromLatin1(code.data(), static_cast<qsizetype>(code.size()))},
            });
        }
    }
    return rows;
}

bool ClientMetadataController::enabled() const noexcept { return enabled_; }
bool ClientMetadataController::busy() const noexcept { return busy_; }
QString ClientMetadataController::locale() const { return locale_; }
QString ClientMetadataController::noticesError() const { return resourceError(snapshot_.notices, noticesFresh()); }
QString ClientMetadataController::statusError() const { return resourceError(snapshot_.status, statusFresh()); }
QString ClientMetadataController::dismissalError() const { return dismissalError_; }

void ClientMetadataController::synchronizeLifecycle()
{
    if (!lifecycle_) return;
    locale_ = lifecycle_->metadataLocale();
    setSnapshot(lifecycle_->metadataSnapshot(), lifecycle_->metadataEnabled(), lifecycle_->metadataBusy());
}

void ClientMetadataController::setSnapshot(ClientMetadataSnapshot snapshot, const bool enabled, const bool busy)
{
    snapshot_ = std::move(snapshot);
    enabled_ = enabled;
    busy_ = busy;
    if (validLocale(QString::fromStdString(snapshot_.locale))) locale_ = QString::fromStdString(snapshot_.locale);
    scheduleExpiry();
    emit changed();
}

void ClientMetadataController::setLocale(const QString& locale)
{
    if (!validLocale(locale) || locale_ == locale) return;
    if (lifecycle_) { lifecycle_->setMetadataLocale(locale); return; }
    locale_ = locale;
    snapshot_ = {};
    snapshot_.locale = locale.toStdString();
    scheduleExpiry();
    emit changed();
}

void ClientMetadataController::refresh()
{
    if (lifecycle_) lifecycle_->refreshMetadata();
}

const client::ClientNotice* ClientMetadataController::currentNotice(
    const QString& id, const QString& revision) const
{
    const auto parsedRevision = revisionValue(revision);
    if (!parsedRevision || !validId(id) || !noticesFresh()) return nullptr;
    for (const auto& notice : snapshot_.notices.value->notices) {
        if (notice.id == id.toStdString() && notice.revision == *parsedRevision &&
            noticeEndFresh(notice) &&
            client::noticeVisible(*snapshot_.notices.value, notice, snapshot_.context, wallNow(), dismissals_)) return &notice;
    }
    return nullptr;
}

bool ClientMetadataController::dismissNotice(const QString& id, const QString& revision)
{
    const auto* notice = currentNotice(id, revision);
    if (!notice || !validAudience(QString::fromStdString(snapshot_.audience))) return false;
    const client::NoticeDismissalKey key{snapshot_.audience, notice->id, notice->revision};
    if (std::ranges::find(dismissals_, key) == dismissals_.end()) {
        if (dismissals_.size() >= MaximumDismissals) dismissals_.erase(dismissals_.begin());
        dismissals_.push_back(key);
    }
    saveDismissals();
    scheduleExpiry();
    emit changed();
    return true;
}

bool ClientMetadataController::openNoticeAction(const QString& id, const QString& revision)
{
    const auto* notice = currentNotice(id, revision);
    if (!notice || !actionAllowed(*notice) || !options_.openUrl) return false;
    const auto url = actionUrl(*notice->action);
    if (!url) return false;
    try { return options_.openUrl(*url); } catch (...) { return false; }
}

void ClientMetadataController::requestReport(const Resource resource)
{
    if (resource == Resource::Notices || resource == Resource::Status) emit reportRequested(resource);
}

void ClientMetadataController::scheduleExpiry()
{
    expiryTimer_.stop();
    auto delay = std::chrono::milliseconds::max();
    const auto wall = wallNow();
    const auto steady = steadyNow();
    const auto considerWall = [&](const auto deadline) {
        if (deadline > wall) delay = (std::min)(delay,
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - wall));
    };
    const auto considerSteady = [&](const auto deadline) {
        if (deadline && *deadline > steady) delay = (std::min)(delay,
            std::chrono::duration_cast<std::chrono::milliseconds>(*deadline - steady));
    };
    if (noticesFresh()) {
        considerWall(snapshot_.notices.value->expiresAt);
        considerSteady(snapshot_.notices.freshnessDeadline);
        for (const auto& notice : snapshot_.notices.value->notices) {
            considerWall(notice.startsAt);
            considerWall(notice.endsAt);
        }
        for (const auto& end : snapshot_.noticeEndDeadlines) {
            if (end.audience == snapshot_.audience) considerSteady(std::optional{end.deadline});
        }
    }
    if (statusFresh()) {
        considerWall(snapshot_.status.value->expiresAt);
        considerWall(snapshot_.status.value->asOf + snapshot_.status.value->maximumAge + std::chrono::milliseconds{1});
        considerSteady(snapshot_.status.freshnessDeadline);
    }
    if (delay != std::chrono::milliseconds::max()) {
        expiryTimer_.start(static_cast<int>((std::min)(delay.count() + 1,
            static_cast<std::chrono::milliseconds::rep>((std::numeric_limits<int>::max)()))));
    }
}

void ClientMetadataController::loadDismissals()
{
    if (options_.dismissalSettingsPath.isEmpty()) return;
    const QFileInfo info(options_.dismissalSettingsPath);
    if (!info.exists()) return;
    QFile input(options_.dismissalSettingsPath);
    if (!info.isFile() || info.size() > MaximumSettingsBytes || !input.open(QIODevice::ReadOnly)) {
        dismissalError_ = QStringLiteral("settings_read_failed");
        return;
    }
    input.close();
    QSettings settings(options_.dismissalSettingsPath, QSettings::IniFormat);
    const auto groups = settings.childGroups();
    const auto keys = settings.childKeys();
    bool countOk = false;
    const auto countText = settings.value(QStringLiteral("dismissals/size")).toString();
    const auto declaredCount = countText.toUInt(&countOk);
    const auto allKeys = settings.allKeys();
    if (groups != QStringList{QStringLiteral("dismissals")} || !keys.isEmpty() ||
        !countOk || QString::number(declaredCount) != countText || declaredCount > MaximumDismissals ||
        allKeys.size() != static_cast<qsizetype>(declaredCount * 3U + 1U)) {
        dismissalError_ = QStringLiteral("settings_invalid");
        return;
    }
    const int count = settings.beginReadArray(QStringLiteral("dismissals"));
    if (count < 0 || count > static_cast<int>(MaximumDismissals)) {
        settings.endArray();
        dismissalError_ = QStringLiteral("settings_invalid");
        return;
    }
    std::vector<client::NoticeDismissalKey> loaded;
    for (int index = 0; index < count; ++index) {
        settings.setArrayIndex(index);
        auto itemKeys = settings.childKeys();
        itemKeys.sort();
        const auto audience = settings.value(QStringLiteral("audience")).toString();
        const auto id = settings.value(QStringLiteral("id")).toString();
        const auto revision = revisionValue(settings.value(QStringLiteral("revision")).toString());
        if (!settings.childGroups().isEmpty() ||
            itemKeys != QStringList{QStringLiteral("audience"), QStringLiteral("id"), QStringLiteral("revision")} ||
            !validAudience(audience) || !validId(id) || !revision) {
            loaded.clear();
            dismissalError_ = QStringLiteral("settings_invalid");
            break;
        }
        client::NoticeDismissalKey item{audience.toStdString(), id.toStdString(), *revision};
        if (std::ranges::find(loaded, item) != loaded.end()) {
            loaded.clear();
            dismissalError_ = QStringLiteral("settings_invalid");
            break;
        }
        loaded.push_back(std::move(item));
    }
    settings.endArray();
    if (settings.status() != QSettings::NoError) {
        dismissalError_ = QStringLiteral("settings_read_failed");
        return;
    }
    if (dismissalError_ == QStringLiteral("none")) dismissals_ = std::move(loaded);
}

void ClientMetadataController::saveDismissals()
{
    if (options_.dismissalSettingsPath.isEmpty()) return;
    // Do not instantiate QSettings on a file that failed the bounded read.
    // Dismissal remains cosmetic and works in memory until a later clean start.
    if (dismissalError_ == QStringLiteral("settings_invalid") ||
        dismissalError_ == QStringLiteral("settings_read_failed")) return;
    const QFileInfo info(options_.dismissalSettingsPath);
    if (info.exists() && (!info.isFile() || info.size() > MaximumSettingsBytes)) {
        dismissalError_ = QStringLiteral("settings_write_failed");
        return;
    }
    QSettings settings(options_.dismissalSettingsPath, QSettings::IniFormat);
    settings.clear();
    settings.beginWriteArray(QStringLiteral("dismissals"), static_cast<int>(dismissals_.size()));
    for (std::size_t index = 0; index < dismissals_.size(); ++index) {
        settings.setArrayIndex(static_cast<int>(index));
        settings.setValue(QStringLiteral("audience"), QString::fromStdString(dismissals_[index].audience));
        settings.setValue(QStringLiteral("id"), QString::fromStdString(dismissals_[index].id));
        settings.setValue(QStringLiteral("revision"), QString::number(dismissals_[index].revision));
    }
    settings.endArray();
    settings.sync();
    dismissalError_ = settings.status() == QSettings::NoError ? QStringLiteral("none")
        : QStringLiteral("settings_write_failed");
}

} // namespace devour::app
