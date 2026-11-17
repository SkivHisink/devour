#include "app/AppPreferences.h"
#include "app/DesktopDiagnostics.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QFont>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QImage>
#include <QPalette>
#include <QPointer>
#include <QQmlContext>
#include <QQmlEngine>
#include <QQuickItem>
#include <QQuickWindow>
#include <QSettings>
#include <QTemporaryDir>
#include <QTranslator>
#include <QtQuickTest>

#include <memory>

// This executable deliberately does not link the desktop composition or any
// VPN runtime. Preferences use an injected INI file inside the build tree.
namespace devour::app {

QString diagnosticsDirectoryPath()
{
    return {};
}

void setClientDiagnosticsRunning(bool)
{
    qFatal("Isolated language preferences must not start desktop diagnostics");
}

} // namespace devour::app

namespace {

QString fixtureTemplate()
{
    const QString root = QString::fromUtf8(DEVOUR_LANGUAGE_TEST_TMP);
    if (!QDir().mkpath(root)) {
        qFatal("Cannot create the language test directory inside the build tree");
    }
    return QDir(root).filePath(QStringLiteral("preferences-XXXXXX"));
}

// Render the desktop-only startup rows while keeping their native integration
// absent. Language and ordinary settings still use the real preferences object.
class DesktopLayoutPreferences final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool launchAtSignInAvailable READ launchAtSignInAvailable CONSTANT)
    Q_PROPERTY(bool launchAtSignIn READ launchAtSignIn WRITE setLaunchAtSignIn NOTIFY changed)
    Q_PROPERTY(bool connectOnStart READ connectOnStart WRITE setConnectOnStart NOTIFY changed)
    Q_PROPERTY(bool startInTray READ startInTray WRITE setStartInTray NOTIFY changed)
    Q_PROPERTY(QString language READ language WRITE setLanguage NOTIFY changed)
    Q_PROPERTY(QString diagnosticsFolder READ diagnosticsFolder CONSTANT)
    Q_PROPERTY(bool diagnosticsEnabled READ diagnosticsEnabled WRITE setDiagnosticsEnabled NOTIFY changed)

public:
    void attach(devour::app::AppPreferences* preferences)
    {
        if (preferences_) disconnect(preferences_, nullptr, this, nullptr);
        preferences_ = preferences;
        connect(preferences_, &devour::app::AppPreferences::changed,
            this, &DesktopLayoutPreferences::changed);
        launchAtSignIn_ = true;
        emit changed();
    }

    [[nodiscard]] bool launchAtSignInAvailable() const { return true; }
    [[nodiscard]] bool launchAtSignIn() const { return launchAtSignIn_; }
    void setLaunchAtSignIn(bool enabled) { launchAtSignIn_ = enabled; emit changed(); }
    [[nodiscard]] bool connectOnStart() const { return preferences_ && preferences_->connectOnStart(); }
    void setConnectOnStart(bool enabled) { if (preferences_) preferences_->setConnectOnStart(enabled); }
    [[nodiscard]] bool startInTray() const { return preferences_ && preferences_->startInTray(); }
    void setStartInTray(bool enabled) { if (preferences_) preferences_->setStartInTray(enabled); }
    [[nodiscard]] QString language() const { return preferences_ ? preferences_->language() : QString{}; }
    void setLanguage(const QString& language) { if (preferences_) preferences_->setLanguage(language); }
    [[nodiscard]] QString diagnosticsFolder() const { return {}; }
    [[nodiscard]] bool diagnosticsEnabled() const { return preferences_ && preferences_->diagnosticsEnabled(); }
    void setDiagnosticsEnabled(bool enabled) { if (preferences_) preferences_->setDiagnosticsEnabled(enabled); }
    Q_INVOKABLE void reset() { if (preferences_) preferences_->reset(); }

signals:
    void changed();

private:
    QPointer<devour::app::AppPreferences> preferences_;
    bool launchAtSignIn_{true};
};

class LanguageTestDriver final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QObject* preferences READ preferences NOTIFY preferencesChanged)
    Q_PROPERTY(QObject* layoutPreferences READ layoutPreferences CONSTANT)

public:
    explicit LanguageTestDriver(QQmlEngine* engine)
        : engine_(engine)
        , directory_(fixtureTemplate())
    {
        if (!directory_.isValid()) {
            qFatal("Cannot create an isolated INI preferences fixture");
        }
        resetFixture();
    }

    [[nodiscard]] QObject* preferences() const { return preferences_.get(); }
    [[nodiscard]] QObject* layoutPreferences() { return &layoutPreferences_; }

    Q_INVOKABLE bool screenshotsEnabled() const
    {
        return !qEnvironmentVariableIsEmpty("DEVOUR_LANGUAGE_SCREENSHOT_DIR");
    }

    Q_INVOKABLE bool saveScreenshot(QObject* object, const QString& name) const
    {
        auto* item = qobject_cast<QQuickItem*>(object);
        auto* window = item ? item->window() : nullptr;
        const auto requested = qEnvironmentVariable("DEVOUR_LANGUAGE_SCREENSHOT_DIR");
        if (!window || requested.isEmpty() || QFileInfo(name).fileName() != name
            || !name.endsWith(QStringLiteral(".png"))
            || qEnvironmentVariable("QT_QPA_PLATFORM") != QStringLiteral("offscreen")) {
            return false;
        }
        const QString root = QFileInfo(QString::fromUtf8(DEVOUR_LANGUAGE_SOURCE_ROOT)).canonicalFilePath();
        const QString destination = QDir::cleanPath(QFileInfo(requested).absoluteFilePath());
        if (root.isEmpty() || !destination.startsWith(root + QLatin1Char('/'), Qt::CaseInsensitive)) {
            return false;
        }
        // Validate the existing ancestor before creating a directory, including
        // junctions/symlinks that could otherwise leave the permitted checkout.
        QFileInfo ancestor(destination);
        while (!ancestor.exists()) ancestor.setFile(ancestor.absolutePath());
        const QString canonicalAncestor = ancestor.canonicalFilePath();
        if (canonicalAncestor.compare(root, Qt::CaseInsensitive) != 0
            && !canonicalAncestor.startsWith(root + QLatin1Char('/'), Qt::CaseInsensitive)) {
            return false;
        }
        if (!QDir().mkpath(destination)) return false;
        const QImage image = window->grabWindow();
        return !image.isNull() && image.save(QDir(destination).filePath(name), "PNG");
    }

    Q_INVOKABLE void resetFixture()
    {
        preferences_.reset();
        settings_ = std::make_unique<QSettings>(settingsPath(), QSettings::IniFormat);
        settings_->clear();
        settings_->setValue(QStringLiteral("app/language"), QStringLiteral("en"));
        settings_->sync();
        createPreferences();
    }

    Q_INVOKABLE void reloadPreferences()
    {
        preferences_.reset();
        settings_->sync();
        settings_ = std::make_unique<QSettings>(settingsPath(), QSettings::IniFormat);
        createPreferences();
    }

    Q_INVOKABLE void setStoredLanguage(const QString& language)
    {
        settings_->setValue(QStringLiteral("app/language"), language);
        reloadPreferences();
    }

    Q_INVOKABLE QString storedLanguage() const
    {
        const QSettings stored(settingsPath(), QSettings::IniFormat);
        return stored.value(QStringLiteral("app/language")).toString();
    }

    Q_INVOKABLE QString effectiveLanguage() const
    {
        return preferences_->effectiveLanguage();
    }

    Q_INVOKABLE QString systemLanguageFor(const QStringList& preferred) const
    {
        return devour::app::AppPreferences::supportedSystemLanguage(preferred);
    }

    Q_INVOKABLE QString expectedTranslation(
        const QString& language, const QString& context, const QString& source) const
    {
        QTranslator translator;
        if (!translator.load(QStringLiteral(":/devour/i18n/devour_%1.qm").arg(language))) {
            return {};
        }
        const auto translated = translator.translate(
            context.toUtf8().constData(), source.toUtf8().constData());
        return translated;
    }

    Q_INVOKABLE bool settingsAreIsolated() const
    {
        return settings_->format() == QSettings::IniFormat
            && QFileInfo(settings_->fileName()).absolutePath() == directory_.path()
            && !preferences_->launchAtSignInAvailable()
            && !preferences_->launchAtSignIn()
            && preferences_->diagnosticsFolder().isEmpty();
    }

signals:
    void preferencesChanged();

private:
    [[nodiscard]] QString settingsPath() const
    {
        return directory_.filePath(QStringLiteral("preferences.ini"));
    }

    void createPreferences()
    {
        preferences_ = std::make_unique<devour::app::AppPreferences>(false, *settings_);
        preferences_->attachEngine(engine_);
        layoutPreferences_.attach(preferences_.get());
        emit preferencesChanged();
    }

    QPointer<QQmlEngine> engine_;
    QTemporaryDir directory_;
    DesktopLayoutPreferences layoutPreferences_;
    std::unique_ptr<QSettings> settings_;
    std::unique_ptr<devour::app::AppPreferences> preferences_;
};

class LanguageQuickTestSetup final : public QObject {
    Q_OBJECT

public slots:
    void applicationAvailable()
    {
#ifdef _WIN32
        // Offscreen QPA has no native font database. Use the installed Windows
        // UI fonts, including Hindi and Chinese fallback faces, without downloads.
        const QDir fonts(QDir(qEnvironmentVariable("WINDIR", QStringLiteral("C:/Windows")))
                             .filePath(QStringLiteral("Fonts")));
        for (const auto* face : {"segoeui.ttf", "segoeuib.ttf", "seguisb.ttf",
                                "Nirmala.ttc", "msyh.ttc"}) {
            if (QFontDatabase::addApplicationFont(fonts.filePath(QString::fromLatin1(face))) < 0) {
                qFatal("Language layout tests require the installed Windows UI fonts");
            }
        }
        QGuiApplication::setFont(QFont(QStringLiteral("Segoe UI"), 9));
#endif
        // Match the desktop palette so Basic popup labels are legible against
        // the production dark surfaces in the optional screenshots.
        QPalette palette;
        palette.setColor(QPalette::Window, QColor("#080D16"));
        palette.setColor(QPalette::WindowText, QColor("#F3F7FC"));
        palette.setColor(QPalette::Base, QColor("#19263A"));
        palette.setColor(QPalette::AlternateBase, QColor("#111A28"));
        palette.setColor(QPalette::Text, QColor("#F3F7FC"));
        palette.setColor(QPalette::PlaceholderText, QColor("#9AABC2"));
        palette.setColor(QPalette::Button, QColor("#19263A"));
        palette.setColor(QPalette::ButtonText, QColor("#F3F7FC"));
        palette.setColor(QPalette::Highlight, QColor("#55F6B3"));
        palette.setColor(QPalette::HighlightedText, QColor("#080D16"));
        palette.setColor(QPalette::ToolTipBase, QColor("#111A28"));
        palette.setColor(QPalette::ToolTipText, QColor("#F3F7FC"));
        palette.setColor(QPalette::Mid, QColor("#2A3A52"));
        palette.setColor(QPalette::Dark, QColor("#22324A"));
        palette.setColor(QPalette::Disabled, QPalette::Text, QColor("#9AABC2"));
        palette.setColor(QPalette::Disabled, QPalette::ButtonText, QColor("#9AABC2"));
        palette.setColor(QPalette::Disabled, QPalette::WindowText, QColor("#9AABC2"));
        palette.setColor(QPalette::Disabled, QPalette::Button, QColor("#111A28"));
        palette.setColor(QPalette::Disabled, QPalette::Base, QColor("#111A28"));
        QGuiApplication::setPalette(palette);
    }

    void qmlEngineAvailable(QQmlEngine* engine)
    {
        driver_ = std::make_unique<LanguageTestDriver>(engine);
        engine->rootContext()->setContextProperty(QStringLiteral("languageTestDriver"), driver_.get());
    }

private:
    std::unique_ptr<LanguageTestDriver> driver_;
};

} // namespace

QUICK_TEST_MAIN_WITH_SETUP(devour_qml_language_tests, LanguageQuickTestSetup)

#include "AppLanguageQuickTest.moc"
