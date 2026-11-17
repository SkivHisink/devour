#pragma once

#include "app/SignedClientMetadataRuntime.h"

#include <QObject>
#include <QPointer>
#include <QString>
#include <QTimer>
#include <QUrl>
#include <QVariantList>

#include <chrono>
#include <functional>
#include <string_view>
#include <vector>

namespace devour::app {

class ClientLifecycleController;

struct ClientMetadataControllerOptions {
    // Empty means memory only. Production supplies an explicit local .ini;
    // tests never use the process-wide QSettings registry or default paths.
    QString dismissalSettingsPath;
    std::function<std::chrono::system_clock::time_point()> wallNow;
    std::function<std::chrono::steady_clock::time_point()> steadyNow;
    std::function<bool(const QUrl&)> openUrl;
    std::function<bool(std::string_view)> actionOriginAllowed;
};

class ClientMetadataController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QVariantList notices READ notices NOTIFY changed)
    Q_PROPERTY(QVariantList services READ services NOTIFY changed)
    Q_PROPERTY(bool enabled READ enabled NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString locale READ locale WRITE setLocale NOTIFY changed)
    // Errors are fixed allowlisted codes for the view to translate.
    Q_PROPERTY(QString noticesError READ noticesError NOTIFY changed)
    Q_PROPERTY(QString statusError READ statusError NOTIFY changed)
    Q_PROPERTY(QString dismissalError READ dismissalError NOTIFY changed)

public:
    enum class Resource { Notices, Status };
    Q_ENUM(Resource)

    explicit ClientMetadataController(
        ClientMetadataControllerOptions options = {}, QObject* parent = nullptr);
    ClientMetadataController(ClientLifecycleController& lifecycle,
        ClientMetadataControllerOptions options = {}, QObject* parent = nullptr);

    [[nodiscard]] QVariantList notices() const;
    [[nodiscard]] QVariantList services() const;
    [[nodiscard]] bool enabled() const noexcept;
    [[nodiscard]] bool busy() const noexcept;
    [[nodiscard]] QString locale() const;
    [[nodiscard]] QString noticesError() const;
    [[nodiscard]] QString statusError() const;
    [[nodiscard]] QString dismissalError() const;
    void setLocale(const QString& locale);

    Q_INVOKABLE void refresh();
    Q_INVOKABLE bool dismissNotice(const QString& id, const QString& revision);
    Q_INVOKABLE bool openNoticeAction(const QString& id, const QString& revision);
    Q_INVOKABLE void requestReport(Resource resource);

    // The lifecycle bridge and offline test driver deliver typed snapshots.
    // This is deliberately not a QML method and cannot accept UI JSON/URLs.
    void setSnapshot(ClientMetadataSnapshot snapshot, bool enabled = true,
        bool busy = false);

signals:
    void changed();
    void reportRequested(Resource resource);

private:
    [[nodiscard]] std::chrono::system_clock::time_point wallNow() const noexcept;
    [[nodiscard]] std::chrono::steady_clock::time_point steadyNow() const noexcept;
    [[nodiscard]] bool noticesFresh() const noexcept;
    [[nodiscard]] bool statusFresh() const noexcept;
    [[nodiscard]] bool noticeEndFresh(const client::ClientNotice& notice) const noexcept;
    [[nodiscard]] bool actionAllowed(const client::ClientNotice& notice) const;
    [[nodiscard]] const client::ClientNotice* currentNotice(
        const QString& id, const QString& revision) const;
    void synchronizeLifecycle();
    void scheduleExpiry();
    void loadDismissals();
    void saveDismissals();

    ClientMetadataControllerOptions options_;
    QPointer<ClientLifecycleController> lifecycle_;
    ClientMetadataSnapshot snapshot_;
    std::vector<client::NoticeDismissalKey> dismissals_;
    bool enabled_{false};
    bool busy_{false};
    QString locale_{QStringLiteral("ru")};
    QString dismissalError_{QStringLiteral("none")};
    QTimer expiryTimer_;
};

} // namespace devour::app
