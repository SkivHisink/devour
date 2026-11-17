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

constexpr auto ConnectOnStartKey = "app/connectOnStart";
constexpr auto StartInTrayKey = "app/startInTray";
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

#ifdef _WIN32
constexpr auto RunKey =
    "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr auto RunValue = "Devour";

[[nodiscard]] QString signInCommand()
{
    return QStringLiteral("\"") +
        QDir::toNativeSeparators(QCoreApplication::applicationFilePath()) +
        QStringLiteral("\" --at-sign-in");
}
#endif

} // namespace

AppPreferences::AppPreferences(const bool startedAtSignIn, QObject* parent)
    : QObject(parent)
    , ownedSettings_(std::make_unique<QSettings>())
    , settings_(*ownedSettings_)
    , startedAtSignIn_(startedAtSignIn)
{
}

AppPreferences::AppPreferences(
    const bool startedAtSignIn, QSettings& settings, QObject* parent)
    : QObject(parent)
    , settings_(settings)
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
#ifdef _WIN32
    return nativeIntegrationEnabled_;
#else
    return false;
#endif
}

bool AppPreferences::launchAtSignIn() const
{
#ifdef _WIN32
    if (!nativeIntegrationEnabled_) {
        return false;
    }
    const QSettings run(QString::fromLatin1(RunKey), QSettings::NativeFormat);
    return run.value(QString::fromLatin1(RunValue))
               .toString()
               .compare(signInCommand(), Qt::CaseInsensitive) == 0;
#else
    return false;
#endif
}

void AppPreferences::setLaunchAtSignIn(const bool enabled)
{
#ifdef _WIN32
    if (!nativeIntegrationEnabled_ || enabled == launchAtSignIn()) {
        return;
    }
    QSettings run(QString::fromLatin1(RunKey), QSettings::NativeFormat);
    if (enabled) {
        run.setValue(QString::fromLatin1(RunValue), signInCommand());
    } else {
        run.remove(QString::fromLatin1(RunValue));
    }
    run.sync();
    emit changed();
#else
    Q_UNUSED(enabled);
#endif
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
    bool signInRemoved = true;
#ifdef _WIN32
    if (nativeIntegrationEnabled_) {
        QSettings run(QString::fromLatin1(RunKey), QSettings::NativeFormat);
        run.remove(QString::fromLatin1(RunValue));
        run.sync();
        signInRemoved = run.status() == QSettings::NoError;
    }
#endif
    settings_.remove(QString::fromLatin1(ConnectOnStartKey));
    settings_.remove(QString::fromLatin1(StartInTrayKey));
    (void)client_runtime::writeSharedLanguage(settings_, QString{}, true, false);
    settings_.remove(QString::fromLatin1(DiagnosticsEnabledKey));
    settings_.remove(QString::fromLatin1(TunnelProtocolKey));
    settings_.sync();
    if (nativeIntegrationEnabled_) {
        setClientDiagnosticsRunning(true);
    }
    applyLanguage();
    emit changed();
    return signInRemoved && settings_.status() == QSettings::NoError;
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
