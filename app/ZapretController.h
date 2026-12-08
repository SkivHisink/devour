#pragma once

#include <QElapsedTimer>
#include <QList>
#include <QMap>
#include <QObject>
#include <QStringList>
#include <QTimer>
#include <QUrl>
#include <QVariantList>

#include <optional>

class QNetworkAccessManager;
class QNetworkReply;

namespace devour::app {

struct ZapretLaunchProfile {
    QString executable;
    QString workingDirectory;
    QStringList arguments;
};

class ZapretController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool supported READ supported CONSTANT)
    Q_PROPERTY(QString directory READ directory NOTIFY changed)
    Q_PROPERTY(QStringList profiles READ profiles NOTIFY changed)
    Q_PROPERTY(QVariantList profileOptions READ profileOptions NOTIFY changed)
    Q_PROPERTY(QString selectedProfile READ selectedProfile NOTIFY changed)
    Q_PROPERTY(QString activeProfile READ activeProfile NOTIFY changed)
    Q_PROPERTY(bool running READ running NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool applyPending READ applyPending NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(QString checkUrl READ checkUrl NOTIFY checkChanged)
    Q_PROPERTY(QString checkState READ checkState NOTIFY checkChanged)
    Q_PROPERTY(int checkStatusCode READ checkStatusCode NOTIFY checkChanged)
    Q_PROPERTY(int checkSamples READ checkSamples NOTIFY checkChanged)
    Q_PROPERTY(int checkSuccesses READ checkSuccesses NOTIFY checkChanged)
    Q_PROPERTY(int checkSampleTarget READ checkSampleTarget CONSTANT)
    Q_PROPERTY(bool canTune READ canTune NOTIFY changed)
    Q_PROPERTY(bool tuningRequiresAdmin READ tuningRequiresAdmin CONSTANT)
    Q_PROPERTY(bool tuning READ tuning NOTIFY changed)
    Q_PROPERTY(int tuningIndex READ tuningIndex NOTIFY changed)
    Q_PROPERTY(int tuningTotal READ tuningTotal NOTIFY changed)
    Q_PROPERTY(int tuningBestSuccesses READ tuningBestSuccesses NOTIFY changed)
    Q_PROPERTY(QString tuningState READ tuningState NOTIFY changed)

public:
    explicit ZapretController(QString settingsPath, QObject* parent = nullptr,
        QNetworkAccessManager* checkNetwork = nullptr);
    ~ZapretController() override;

    [[nodiscard]] bool supported() const;
    [[nodiscard]] QString directory() const { return directory_; }
    [[nodiscard]] QStringList profiles() const;
    [[nodiscard]] QVariantList profileOptions() const;
    [[nodiscard]] QString selectedProfile() const { return selectedProfile_; }
    [[nodiscard]] QString activeProfile() const { return active_ ? active_->id : QString{}; }
    [[nodiscard]] bool running() const { return process_ != nullptr; }
    [[nodiscard]] bool busy() const { return starting_ || stopping_ || switching_ || tuning_; }
    [[nodiscard]] bool applyPending() const;
    [[nodiscard]] QString error() const { return error_; }
    [[nodiscard]] QString checkUrl() const { return checkUrl_.toString(QUrl::FullyEncoded); }
    [[nodiscard]] QString checkState() const { return checkUrl_.isEmpty() ? QStringLiteral("unconfigured") : checkState_; }
    [[nodiscard]] int checkStatusCode() const { return checkStatusCode_; }
    [[nodiscard]] int checkSamples() const { return checkSamples_; }
    [[nodiscard]] int checkSuccesses() const { return checkSuccesses_; }
    [[nodiscard]] int checkSampleTarget() const { return 3; }
    [[nodiscard]] bool canTune() const;
    [[nodiscard]] bool tuningRequiresAdmin() const;
    [[nodiscard]] bool tuning() const { return tuning_.has_value(); }
    [[nodiscard]] int tuningIndex() const;
    [[nodiscard]] int tuningTotal() const;
    [[nodiscard]] int tuningBestSuccesses() const { return tuningState() == "selected" ? tuningBestSuccesses_ : 0; }
    [[nodiscard]] QString tuningState() const;
    void setEnabled(bool enabled);

    Q_INVOKABLE void chooseDirectory(const QUrl& folder);
    Q_INVOKABLE void refresh();
    Q_INVOKABLE void selectProfile(const QString& id);
    Q_INVOKABLE QString profileArgumentsText(const QString& id) const;
    Q_INVOKABLE bool saveCustomProfile(const QString& id, const QString& name, const QString& argumentsText);
    Q_INVOKABLE void applyProfile();
    Q_INVOKABLE void start();
    Q_INVOKABLE void stop();
    Q_INVOKABLE bool setCheckUrl(const QString& url);
    Q_INVOKABLE void tuneProfiles();
    Q_INVOKABLE void cancelTuning();

    [[nodiscard]] static std::optional<ZapretLaunchProfile> readLaunchProfile(
        const QString& bundleDirectory, const QString& fileName);

signals:
    void changed();
    void checkChanged();

private:
    struct CustomProfile {
        QString name;
        QString arguments;
    };
    struct RunningProfile {
        QString id;
        ZapretLaunchProfile launch;
    };
    struct ProfileSwitch {
        RunningProfile target;
        RunningProfile previous;
        bool restoring = false;
    };
    struct ProfileTuning {
        QList<RunningProfile> candidates;
        std::optional<RunningProfile> previous;
        qsizetype index = 0;
        qsizetype bestIndex = -1;
        int bestSuccesses = 0;
        QString result;
    };

    [[nodiscard]] std::optional<ZapretLaunchProfile> resolveProfile(const QString& id) const;
    [[nodiscard]] bool saveSelection(const QString& directory, const QString& profile);
    void startProcess(RunningProfile profile);
    void handleLaunchFailure(const QString& error);
    void stopProcess();
    void updateError(QString error = {});
    void observeProcess();
    void continueTuning();
    void advanceTuning(int successes = 0);
    void finishTuning(const QString& error = {});
    [[nodiscard]] bool shouldCheckConnection() const;
    [[nodiscard]] bool resetConnectionCheck();
    void synchronizeConnectionCheck();
    void checkConnection();
    void connectionCheckFinished(QNetworkReply* reply);

    const QString settingsPath_;
    QString directory_;
    QStringList builtinProfiles_;
    QMap<QString, CustomProfile> customProfiles_;
    QString selectedProfile_;
    QString error_;
    std::optional<RunningProfile> active_;
    std::optional<ProfileSwitch> switching_;
    std::optional<ProfileTuning> tuning_;
    QString tuningResult_;
    int tuningBestSuccesses_ = 0;
    bool enabled_ = false;
    bool starting_ = false;
    bool cancelStart_ = false;
    bool stopping_ = false;
    void* process_ = nullptr;
    QTimer processTimer_;
    QElapsedTimer switchLaunchTimer_;
    QTimer tuningTimer_;
    QUrl checkUrl_;
    QString checkState_ = QStringLiteral("idle");
    int checkStatusCode_ = 0;
    int checkSamples_ = 0;
    int checkSuccesses_ = 0;
    QNetworkAccessManager* checkNetwork_ = nullptr;
    QNetworkReply* checkReply_ = nullptr;
    QTimer checkTimer_;
};

} // namespace devour::app
