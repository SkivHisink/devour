#pragma once

#include "app/GitHubReleaseAsset.h"
#include "app/QtUpdateFeedTransport.h"
#include "client/UpdateReleaseTrust.h"

#include <QObject>
#include <QString>
#include <QTimer>
#include <QUrl>
#include <chrono>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <thread>

class QSettings;

namespace devour::app {

struct ClientUpdateDiscoveryOptions {
    // An explicit app-wide file, shared across accounts. Empty fails closed.
    // Tests supply their own temporary path and never use registry defaults.
    QString settingsPath;
    std::function<std::chrono::system_clock::time_point()> wallNow;
    std::function<std::chrono::steady_clock::time_point()> steadyNow;
    std::string installedVersion;
    std::string expectedChannel;
    profile::TrustedSigningKeys trustedUpdateKeys;
    std::function<bool(const QUrl&)> openUrl;
    UpdateFeedFetch fetch;
    GitHubAssetKind assetKind{GitHubAssetKind::None};
    QString updatesDirectory;
    GitHubMsiInstall installMsi;
    bool checkGitHubReleases{false};
};

class ClientUpdateDiscoveryController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool available READ available NOTIFY changed)
    Q_PROPERTY(QString version READ version NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool canInstallMsi READ canInstallMsi NOTIFY changed)
    Q_PROPERTY(QString directDownloadName READ directDownloadName NOTIFY changed)
    Q_PROPERTY(QString installCommand READ installCommand NOTIFY changed)
    Q_PROPERTY(QString updateStatus READ updateStatus NOTIFY changed)
    Q_PROPERTY(int updatePercent READ updatePercent NOTIFY changed)
    Q_PROPERTY(QString errorCode READ errorCode NOTIFY changed)
    Q_PROPERTY(bool canCheck READ canCheck NOTIFY changed)
    Q_PROPERTY(QString checkState READ checkState NOTIFY changed)
    Q_PROPERTY(QString installedVersion READ installedVersion CONSTANT)
public:
    explicit ClientUpdateDiscoveryController(ClientUpdateDiscoveryOptions options = {},
        QObject* parent = nullptr);
    ~ClientUpdateDiscoveryController() override;

    [[nodiscard]] bool available() const;
    [[nodiscard]] QString version() const;
    [[nodiscard]] bool busy() const noexcept { return busy_; }
    [[nodiscard]] QString errorCode() const { return errorCode_; }
    [[nodiscard]] bool canCheck() const { return options_.checkGitHubReleases && !busy_ && !quitting_; }
    // Empty when this build has no user-visible check; otherwise "idle",
    // "checking", "current", "available" or "failed".
    [[nodiscard]] QString checkState() const;
    [[nodiscard]] QString installedVersion() const { return QString::fromStdString(options_.installedVersion); }

    // C++ lifecycle bridge only: callers pass fresh authenticated operator
    // policy, never QML text or a user-entered URL. Repeated policy projection
    // cannot reset the app-wide daily budget or an accepted release deadline.
    void setSource(std::optional<client::PolicyUpdateFeed> source,
        std::string canonicalDeviceId,
        std::chrono::system_clock::time_point policyExpiresAt,
        std::chrono::steady_clock::time_point freshnessDeadline,
        bool networkAllowed);
    // The operator's signed policy names a newer version: look for it within
    // minutes. The offer itself still comes only from the published release.
    void setAnnouncedVersion(const QString& version);
    void checkDue();
    void cancelForQuit();
    // The installer was started, but this process could not make way for it.
    void installerExitExpired();

    [[nodiscard]] bool canInstallMsi() const;
    [[nodiscard]] QString directDownloadName() const;
    [[nodiscard]] QString installCommand() const;
    [[nodiscard]] QString updateStatus() const;
    [[nodiscard]] int updatePercent() const { return updatePercent_; }
    Q_INVOKABLE bool openReleasePage();
    Q_INVOKABLE bool openDirectDownload();
    Q_INVOKABLE void startMsiUpdate();
    // The user's own request is not held back by the automatic schedule.
    Q_INVOKABLE void checkNow();

signals:
    void changed();
    void msiLaunched();

private:
    [[nodiscard]] std::chrono::system_clock::time_point wallNow() const;
    [[nodiscard]] std::chrono::steady_clock::time_point steadyNow() const;
    [[nodiscard]] bool sourceFresh() const;
    [[nodiscard]] bool announcementPending() const;
    [[nodiscard]] std::chrono::seconds attemptInterval() const;
    [[nodiscard]] bool attemptBudgetAvailable() const;
    bool loadAttempt();
    bool readAttempt();
    bool reserveAttempt(bool requested);
    void startCheck(bool requested);
    bool rememberRelease(const client::UpdateReleaseManifest& release);
    bool loadGitHubOffer(const QSettings& settings, qlonglong attempt);
    bool rememberGitHubOffer(const QString& version, const std::optional<GitHubReleaseAsset>& asset);
    [[nodiscard]] const GitHubReleaseAsset* githubAsset() const;
    void finishGitHubCheck(const std::string& document, bool reserved);
    void finishUpdateRefresh(const UpdateFeedFetchResult& result);
    void installOffer(const GitHubReleaseAsset& asset);
    [[nodiscard]] QString releaseScope() const;
    void schedule();
    void clearOffer();
    void finish(quint64 generation, std::chrono::system_clock::time_point authorityExpiresAt,
        std::chrono::steady_clock::time_point authorityDeadline, UpdateFeedFetchResult result);

    ClientUpdateDiscoveryOptions options_;
    std::optional<client::PolicyUpdateFeed> source_;
    std::string deviceId_;
    std::chrono::system_clock::time_point policyExpiresAt_{};
    std::chrono::steady_clock::time_point policyDeadline_{};
    std::optional<std::chrono::system_clock::time_point> lastAttempt_;
    std::optional<std::chrono::steady_clock::time_point> lastAttemptSteady_;
    std::optional<std::chrono::steady_clock::time_point> settingsRetryAt_;
    struct ObservedRelease { quint64 sequence{0}; QString digest; };
    // Bounded per-feed high-water marks prevent replay after restart/account
    // changes. Only a scope hash, sequence and signed-body digest are stored.
    std::map<QString, ObservedRelease> observedReleases_;
    std::optional<client::UpdateReleaseManifest> release_;
    std::chrono::steady_clock::time_point releaseDeadline_{};
    struct GitHubOffer {
        QString version;
        std::optional<GitHubReleaseAsset> asset;
        std::chrono::system_clock::time_point expiresAt;
        std::chrono::steady_clock::time_point deadline;
    };
    std::optional<GitHubOffer> githubOffer_;
    // When an answer came that the file could not take: what the file says
    // about releases up to this second is older and no longer counts.
    std::optional<qlonglong> unsavedAnswerUtc_;
    std::string announcedVersion_;
    QString errorCode_{QStringLiteral("none")};
    GitHubMsiStatus msiStatus_{GitHubMsiStatus::Idle};
    QString installVersion_;
    int updatePercent_{0};
    bool networkAllowed_{false};
    bool settingsHealthy_{false};
    bool busy_{false};
    bool checking_{false};
    // Results of the checks this process made, not of a cached schedule.
    bool checked_{false};
    bool lastCheckSucceeded_{false};
    // GitHub gave a valid answer, whether or not it could be saved.
    bool lastCheckAnswered_{false};
    quint64 generation_{0};
    QTimer timer_;
    std::mutex handoffMutex_;
    bool quitting_{false};
    std::jthread worker_;
};

} // namespace devour::app
