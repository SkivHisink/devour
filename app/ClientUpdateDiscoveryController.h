#pragma once

#include "app/QtUpdateFeedTransport.h"
#include "client/UpdateReleaseTrust.h"

#include <QObject>
#include <QString>
#include <QTimer>
#include <QUrl>
#include <chrono>
#include <functional>
#include <map>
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
    bool checkGitHubReleases{false};
};

class ClientUpdateDiscoveryController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool available READ available NOTIFY changed)
    Q_PROPERTY(QString version READ version NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString errorCode READ errorCode NOTIFY changed)
public:
    explicit ClientUpdateDiscoveryController(ClientUpdateDiscoveryOptions options = {},
        QObject* parent = nullptr);
    ~ClientUpdateDiscoveryController() override;

    [[nodiscard]] bool available() const;
    [[nodiscard]] QString version() const;
    [[nodiscard]] bool busy() const noexcept { return busy_; }
    [[nodiscard]] QString errorCode() const { return errorCode_; }

    // C++ lifecycle bridge only: callers pass fresh authenticated operator
    // policy, never QML text or a user-entered URL. Repeated policy projection
    // cannot reset the app-wide daily budget or an accepted release deadline.
    void setSource(std::optional<client::PolicyUpdateFeed> source,
        std::string canonicalDeviceId,
        std::chrono::system_clock::time_point policyExpiresAt,
        std::chrono::steady_clock::time_point freshnessDeadline,
        bool networkAllowed);
    void checkDue();

    Q_INVOKABLE bool openReleasePage();

signals:
    void changed();

private:
    [[nodiscard]] std::chrono::system_clock::time_point wallNow() const;
    [[nodiscard]] std::chrono::steady_clock::time_point steadyNow() const;
    [[nodiscard]] bool sourceFresh() const;
    [[nodiscard]] bool dailyBudgetAvailable() const;
    bool loadAttempt();
    bool reserveAttempt();
    bool rememberRelease(const client::UpdateReleaseManifest& release);
    bool loadGitHubOffer(const QSettings& settings, qlonglong attempt);
    bool rememberGitHubOffer(const QString& version);
    void finishGitHubCheck(const std::string& document);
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
    std::optional<std::chrono::steady_clock::time_point> nextAttemptSteady_;
    std::optional<std::chrono::steady_clock::time_point> settingsRetryAt_;
    struct ObservedRelease { quint64 sequence{0}; QString digest; };
    // Bounded per-feed high-water marks prevent replay after restart/account
    // changes. Only a scope hash, sequence and signed-body digest are stored.
    std::map<QString, ObservedRelease> observedReleases_;
    std::optional<client::UpdateReleaseManifest> release_;
    std::chrono::steady_clock::time_point releaseDeadline_{};
    struct GitHubOffer {
        QString version;
        std::chrono::system_clock::time_point expiresAt;
        std::chrono::steady_clock::time_point deadline;
    };
    std::optional<GitHubOffer> githubOffer_;
    QString errorCode_{QStringLiteral("none")};
    bool networkAllowed_{false};
    bool settingsHealthy_{false};
    bool busy_{false};
    quint64 generation_{0};
    QTimer timer_;
    std::jthread worker_;
};

} // namespace devour::app
