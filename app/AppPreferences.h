#pragma once

#include "app/SignInIntegration.h"

#include <QObject>
#include <QPointer>
#include <QSettings>
#include <QString>
#include <QStringList>
#include <QTranslator>

#include <memory>

class QQmlEngine;

namespace devour::app {

// Settings of the application itself, as opposed to the VPN route: launch at
// sign-in, connect on start, start hidden in the tray, interface language.
// Stored per user; none of them carries anything secret.
class AppPreferences final : public QObject {
    Q_OBJECT

    Q_PROPERTY(bool launchAtSignInAvailable READ launchAtSignInAvailable CONSTANT)
    Q_PROPERTY(
        bool launchAtSignIn READ launchAtSignIn WRITE setLaunchAtSignIn NOTIFY changed)
    Q_PROPERTY(bool launchAtSignInBlocked READ launchAtSignInBlocked NOTIFY changed)
    Q_PROPERTY(bool launchAtSignInError READ launchAtSignInError NOTIFY changed)
    Q_PROPERTY(
        bool connectOnStart READ connectOnStart WRITE setConnectOnStart NOTIFY changed)
    Q_PROPERTY(bool startInTray READ startInTray WRITE setStartInTray NOTIFY changed)
    Q_PROPERTY(bool linuxKillSwitch READ linuxKillSwitch WRITE setLinuxKillSwitch NOTIFY changed)
    // "" follows the system language; otherwise ru/en/de/fr/hi/zh/es.
    Q_PROPERTY(QString language READ language WRITE setLanguage NOTIFY changed)
    // The language the interface is in now: the saved one, or the system's.
    Q_PROPERTY(QString effectiveLanguage READ effectiveLanguage NOTIFY languageChanged)
    // This process was started by the sign-in entry, not by the user.
    Q_PROPERTY(bool startedAtSignIn READ startedAtSignIn CONSTANT)
    // Folder of the diagnostic log (no keys or addresses are written there),
    // as a file URL for "open folder"; empty when there is none.
    Q_PROPERTY(QString diagnosticsFolder READ diagnosticsFolder CONSTANT)
    // The user's switch for writing that log; applies immediately.
    Q_PROPERTY(bool diagnosticsEnabled READ diagnosticsEnabled
            WRITE setDiagnosticsEnabled NOTIFY changed)
    // Catalog code of the tunnel protocol the user pinned, "" for automatic.
    // Written only once a connection through it came up, so a protocol that
    // failed or crashed is never restored at the next start.
    Q_PROPERTY(QString tunnelProtocol READ tunnelProtocol
            WRITE setTunnelProtocol NOTIFY changed)

public:
    explicit AppPreferences(bool startedAtSignIn, QObject* parent = nullptr);
    // A caller-owned settings store for isolated hosts. Native sign-in and
    // diagnostic-log integration are disabled; the store must outlive us.
    AppPreferences(bool startedAtSignIn, QSettings& settings,
        QObject* parent = nullptr);

    AppPreferences(bool startedAtSignIn, QSettings& settings, SignInIntegration signIn,
        QObject* parent = nullptr);

    void reconcileLaunchAtSignIn();
    [[nodiscard]] bool launchAtSignInBlocked() const;
    [[nodiscard]] bool launchAtSignInError() const noexcept { return signInError_; }

    // Installs the saved language before the first window is created, and
    // keeps the engine so a later change can retranslate what is on screen.
    void attachEngine(QQmlEngine* engine);

    [[nodiscard]] bool launchAtSignInAvailable() const noexcept;
    [[nodiscard]] bool launchAtSignIn() const;
    void setLaunchAtSignIn(bool enabled);
    [[nodiscard]] bool connectOnStart() const;
    void setConnectOnStart(bool enabled);
    [[nodiscard]] bool startInTray() const;
    void setStartInTray(bool enabled);
    [[nodiscard]] bool linuxKillSwitch() const;
    void setLinuxKillSwitch(bool enabled);
    [[nodiscard]] QString language() const;
    void setLanguage(const QString& language);
    // A supported locale from the display language (not regional format).
    // Unsupported display languages use Russian, the primary UI language.
    [[nodiscard]] static QString systemLanguage();
    [[nodiscard]] static QString supportedSystemLanguage(
        const QStringList& displayLanguages);
    // The saved language, or the system one when following the system.
    [[nodiscard]] QString effectiveLanguage() const;
    [[nodiscard]] bool startedAtSignIn() const noexcept;
    [[nodiscard]] static QString diagnosticsFolder();
    [[nodiscard]] bool diagnosticsEnabled() const;
    void setDiagnosticsEnabled(bool enabled);
    [[nodiscard]] QString tunnelProtocol() const;
    void setTunnelProtocol(const QString& code);

    // Forgets every setting on this page and restores the default sign-in state.
    Q_INVOKABLE bool reset();

signals:
    void changed();
    void languageChanged();

private:
    void applyLanguage();

    std::unique_ptr<QSettings> ownedSettings_;
    QSettings& settings_;
    SignInIntegration signIn_;
    QTranslator translator_;
    bool translatorInstalled_{false};
    QPointer<QQmlEngine> engine_;
    bool signInError_{false};
    bool startedAtSignIn_{false};
    bool nativeIntegrationEnabled_{true};
};

} // namespace devour::app
