#include "app/AppPreferences.h"

#include "app/DesktopDiagnostics.h"
#include "client_runtime/RuntimeLanguagePreferences.h"

#include <QCoreApplication>
#include <QDir>
#include <QLocale>
#include <QQmlEngine>
#include <QUrl>

namespace devour::app {

namespace {

constexpr auto SignInChoiceKey = "app/launchAtSignInChoice";
constexpr auto ConnectOnStartKey = "app/connectOnStart";
constexpr auto StartInTrayKey = "app/startInTray";
constexpr auto LinuxKillSwitchKey = "network/linuxKillSwitch";
constexpr auto TunnelProtocolKey = "route/tunnelProtocol";

// A catalog code such as "hysteria2" or "vless_tls"; nothing else is kept.
[[nodiscard]] bool isProtocolCode(const QString& code)
{
    if (code.size() > 32) return false;
    for (const QChar character : code) {
        if (!(character >= u'a' && character <= u'z') && !(character >= u'0' && character <= u'9') &&
            character != u'_') return false;
    }
    return true;
}

} // namespace

AppPreferences::AppPreferences(const bool startedAtSignIn, QObject* parent)
    : QObject(parent)
    , ownedSettings_(std::make_unique<QSettings>())
    , settings_(*ownedSettings_)
    , signIn_(nativeSignInIntegration())
    , startedAtSignIn_(startedAtSignIn)
{
}

AppPreferences::AppPreferences(
    const bool startedAtSignIn, QSettings& settings, QObject* parent)
    : AppPreferences(startedAtSignIn, settings, SignInIntegration{}, parent)
{
}

AppPreferences::AppPreferences(
    const bool startedAtSignIn, QSettings& settings, SignInIntegration signIn, QObject* parent)
    : QObject(parent)
    , settings_(settings)
    , signIn_(std::move(signIn))
    , startedAtSignIn_(startedAtSignIn)
    , nativeIntegrationEnabled_(false)
{
}

void AppPreferences::attachEngine(QQmlEngine* engine)
{
    engine_ = engine;
    applyLanguage();
}

bool AppPreferences::launchAtSignInAvailable() const noexcept
{
    return static_cast<bool>(signIn_.read);
}

bool AppPreferences::launchAtSignIn() const
{
    if (!launchAtSignInAvailable()) return false;
    const auto state = signIn_.read();
    return state.registered && !state.blocked;
}

bool AppPreferences::launchAtSignInBlocked() const
{
    return launchAtSignInAvailable() && signIn_.read().blocked;
}

void AppPreferences::reconcileLaunchAtSignIn()
{
    if (!signIn_.defaultOn || settings_.value(QLatin1String(SignInChoiceKey)) == QStringLiteral("off")) return;
    signInError_ = !signIn_.write(true, false);
    emit changed();
}

void AppPreferences::setLaunchAtSignIn(const bool enabled)
{
    if (!launchAtSignInAvailable()) return;
    signInError_ = !signIn_.write(enabled, true);
    if (!signInError_) {
        const QLatin1String key(SignInChoiceKey);
        const auto previous = settings_.value(key);
        settings_.setValue(key, enabled ? QStringLiteral("on") : QStringLiteral("off"));
        settings_.sync();
        signInError_ = settings_.status() != QSettings::NoError;
        if (signInError_) {
            if (previous.isValid()) settings_.setValue(key, previous);
            else settings_.remove(key);
        }
    }
    emit changed();
}

bool AppPreferences::connectOnStart() const
{
    return settings_.value(QString::fromLatin1(ConnectOnStartKey), false).toBool();
}

void AppPreferences::setConnectOnStart(const bool enabled)
{
    if (enabled == connectOnStart()) {
        return;
    }
    settings_.setValue(QString::fromLatin1(ConnectOnStartKey), enabled);
    emit changed();
}

bool AppPreferences::startInTray() const
{
    return settings_.value(QString::fromLatin1(StartInTrayKey), false).toBool();
}

void AppPreferences::setStartInTray(const bool enabled)
{
    if (enabled == startInTray()) {
        return;
    }
    settings_.setValue(QString::fromLatin1(StartInTrayKey), enabled);
    emit changed();
}

bool AppPreferences::linuxKillSwitch() const
{
    return settings_.value(QString::fromLatin1(LinuxKillSwitchKey), false).toBool();
}

void AppPreferences::setLinuxKillSwitch(const bool enabled)
{
    if (enabled == linuxKillSwitch()) return;
    settings_.setValue(QString::fromLatin1(LinuxKillSwitchKey), enabled);
    settings_.sync();
    emit changed();
}

QString AppPreferences::tunnelProtocol() const
{
    const QString stored = settings_.value(QString::fromLatin1(TunnelProtocolKey)).toString();
    return isProtocolCode(stored) ? stored : QString{};
}

void AppPreferences::setTunnelProtocol(const QString& code)
{
    if (!isProtocolCode(code) || code == tunnelProtocol()) {
        return;
    }
    if (code.isEmpty()) settings_.remove(QString::fromLatin1(TunnelProtocolKey));
    else settings_.setValue(QString::fromLatin1(TunnelProtocolKey), code);
    // Persist now: the choice must survive an abnormal exit of this process.
    settings_.sync();
    emit changed();
}

QString AppPreferences::language() const
{
    return client_runtime::sharedLanguage(settings_);
}

void AppPreferences::setLanguage(const QString& language)
{
    if (!client_runtime::writeSharedLanguage(settings_, language)) {
        return;
    }
    applyLanguage();
    emit changed();
}

QString AppPreferences::systemLanguage()
{
    // The Windows display language, not the regional format: an English
    // Windows with Russian date/number formats must stay English.
    return supportedSystemLanguage(QLocale::system().uiLanguages());
}

QString AppPreferences::supportedSystemLanguage(const QStringList& displayLanguages)
{
    if (displayLanguages.isEmpty()) {
        return QStringLiteral("ru");
    }
    switch (QLocale(displayLanguages.constFirst()).language()) {
    case QLocale::English: return QStringLiteral("en");
    case QLocale::German: return QStringLiteral("de");
    case QLocale::French: return QStringLiteral("fr");
    case QLocale::Hindi: return QStringLiteral("hi");
    case QLocale::Chinese: return QStringLiteral("zh");
    case QLocale::Spanish: return QStringLiteral("es");
    default: return QStringLiteral("ru");
    }
}

QString AppPreferences::effectiveLanguage() const
{
    const QString selected = language();
    return selected.isEmpty() ? systemLanguage() : selected;
}

bool AppPreferences::startedAtSignIn() const noexcept
{
    return startedAtSignIn_;
}

QString AppPreferences::diagnosticsFolder()
{
    const QString path = diagnosticsDirectoryPath();
    return path.isEmpty() ? QString{} : QUrl::fromLocalFile(path).toString();
}

bool AppPreferences::diagnosticsEnabled() const
{
    return settings_.value(QString::fromLatin1(DiagnosticsEnabledKey), true).toBool();
}

void AppPreferences::setDiagnosticsEnabled(const bool enabled)
{
    if (enabled == diagnosticsEnabled()) {
        return;
    }
    settings_.setValue(QString::fromLatin1(DiagnosticsEnabledKey), enabled);
    settings_.sync();
    if (nativeIntegrationEnabled_) {
        setClientDiagnosticsRunning(enabled);
    }
    emit changed();
}

bool AppPreferences::reset()
{
    const bool signInRestored = !launchAtSignInAvailable() || signIn_.write(signIn_.defaultOn, false);
    signInError_ = !signInRestored;
    settings_.remove(QLatin1String(SignInChoiceKey));
    settings_.remove(QString::fromLatin1(ConnectOnStartKey));
    settings_.remove(QString::fromLatin1(LinuxKillSwitchKey));
    settings_.remove(QString::fromLatin1(StartInTrayKey));
    (void)client_runtime::writeSharedLanguage(settings_, QString{}, true, false);
    // The VPN service remembers an Off, so taking it back is a choice too.
    if (!diagnosticsEnabled()) settings_.setValue(QString::fromLatin1(DiagnosticsEnabledKey), true);
    settings_.remove(QString::fromLatin1(TunnelProtocolKey));
    settings_.sync();
    if (nativeIntegrationEnabled_) {
        setClientDiagnosticsRunning(true);
    }
    applyLanguage();
    emit changed();
    return signInRestored && settings_.status() == QSettings::NoError;
}

void AppPreferences::applyLanguage()
{
    if (translatorInstalled_) {
        QCoreApplication::removeTranslator(&translator_);
        translatorInstalled_ = false;
    }
    const QString selected = effectiveLanguage();
    // This affects only this process: localized account titles and Qt's UI
    // number/date formatting follow the selected language, not Windows settings.
    QLocale::setDefault(QLocale(selected));
    if (translator_.load(QStringLiteral(":/devour/i18n/devour_%1.qm").arg(selected))) {
        translatorInstalled_ = QCoreApplication::installTranslator(&translator_);
    }
    if (engine_ != nullptr) {
        engine_->retranslate();
    }
    emit languageChanged();
}

} // namespace devour::app
