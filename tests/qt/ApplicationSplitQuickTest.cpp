#include "app/ApplicationSplitDraft.h"
#include "app/SplitTunnelController.h"

#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QImage>
#include <QQmlContext>
#include <QQmlEngine>
#include <QQuickItem>
#include <QQuickItemGrabResult>
#include <QQuickWindow>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <QTranslator>
#include <QtQuickTest>

#include <memory>

namespace {

QString fixtureTemplate()
{
    const auto root = QString::fromUtf8(DEVOUR_SPLIT_TEST_ROOT);
    if (!QDir().mkpath(root)) qFatal("Cannot create isolated split test root");
    return QDir(root).filePath(QStringLiteral("fixture-XXXXXX"));
}

class ApplicationSplitTestDriver final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QObject* splitTunnel READ splitTunnel NOTIFY fixtureChanged)
    Q_PROPERTY(int policyChanges READ policyChanges NOTIFY countersChanged)
    Q_PROPERTY(int dnsCalls READ dnsCalls NOTIFY countersChanged)

public:
    explicit ApplicationSplitTestDriver(QQmlEngine* engine)
        : QObject(engine), engine_(engine), directory_(fixtureTemplate())
    {
        if (!directory_.isValid()) qFatal("Cannot create isolated split fixture");
        resetFixture();
    }

    QObject* splitTunnel() const { return controller_.get(); }
    int policyChanges() const { return policyChanges_; }
    int dnsCalls() const { return dnsCalls_; }

    Q_INVOKABLE void resetFixture(bool malformed = false, bool inverseMalformed = false)
    {
        restoreStorage();
        controller_.reset();
        shared_ = std::make_shared<devour::app::SplitTunnelSettings>();
        if (!QDir().mkpath(QFileInfo(settingsPath()).absolutePath())) qFatal("Cannot create settings fixture parent");
        QSettings settings(settingsPath(), QSettings::IniFormat);
        settings.clear();
        settings.setValue("splitTunnel/enabled", true);
        settings.setValue("splitTunnel/entries", QStringList{QStringLiteral("192.168.0.0/16")});
        if (malformed) settings.setValue("splitTunnel/applicationDraftV1", "{\"version\":99}");
        if (inverseMalformed) settings.setValue("splitTunnel/inverseDraftV1", "[99,[]]");
        settings.sync();
        if (settings.status() != QSettings::NoError) qFatal("Cannot write split fixture");
        reload();
    }

    Q_INVOKABLE void reload()
    {
        controller_.reset();
        policyChanges_ = 0;
        dnsCalls_ = 0;
        controller_ = std::make_unique<devour::app::SplitTunnelController>(shared_,
            devour::app::SplitTunnelControllerOptions{
                .settingsFile = settingsPath(),
                .lookupHost = [this](const QString&, QObject*, auto) {
                    ++dnsCalls_;
                    emit countersChanged();
                    return -1;
                },
                .abortLookup = [](int) {}});
        controller_->setApplicationProtocol(QStringLiteral("xray_client"));
        connect(controller_.get(), &devour::app::SplitTunnelController::policyUpdated, this, [this] {
            ++policyChanges_;
            emit countersChanged();
        });
        emit fixtureChanged();
        emit countersChanged();
    }

    Q_INVOKABLE bool sitePolicyUnchanged() const
    {
        return shared_->policy() == devour::agent::SplitTunnelPolicy{
            .mode = devour::agent::SplitTunnelMode::Exclude, .prefixes = {{0xc0a80000U, 16U}}};
    }

    Q_INVOKABLE void setApplicationProtocol(const QString& protocol) { controller_->setApplicationProtocol(protocol); }

    Q_INVOKABLE void advertiseLiveApplicationPolicy()
    {
        controller_->setApplicationConnectionState(true, true);
        controller_->setLiveApplicationPolicyAdmission([](const devour::agent::SplitTunnelPolicy&) { return QString{}; });
        controller_->setApplicationRoutingCapabilities({.available = true, .applicationSplitTunnelAvailable = true,
            .liveApplicationPolicyAvailable = true});
    }

    Q_INVOKABLE QString missingExecutable() const
    {
        return devour::app::ApplicationSplitDraft::canonicalExecutable(directory_.filePath(QStringLiteral("missing.exe")));
    }

    Q_INVOKABLE bool resetAll() { return controller_->reset(); }
    Q_INVOKABLE bool clearDrafts() { return controller_->clearDrafts(); }
    Q_INVOKABLE bool inversePolicyMatches(const QStringList& domains, const int ipv4, const int ipv6) const
    {
        const auto policy = shared_->policy();
        std::vector<std::string> expected;
        for (const auto& domain : domains) expected.push_back(domain.toStdString());
        return policy.mode == devour::agent::SplitTunnelMode::Include && policy.domains == expected &&
            policy.prefixes.size() == static_cast<std::size_t>(ipv4) &&
            policy.ipv6Prefixes.size() == static_cast<std::size_t>(ipv6) &&
            shared_->validationError().empty();
    }
    Q_INVOKABLE void rejectInverseAdmission(const bool reject)
    {
        setInverseAdmissionError(reject ? QStringLiteral("capability") : QString{});
    }
    Q_INVOKABLE void setInverseAdmissionError(const QString& error)
    {
        controller_->setPolicyAdmission([error](const devour::agent::SplitTunnelPolicy& policy) {
            return policy.mode == devour::agent::SplitTunnelMode::Include ? error : QString{};
        });
    }

    Q_INVOKABLE bool failedResetPreservesBothLists()
    {
        const auto before = qobject_cast<devour::app::ApplicationSplitDraft*>(controller_->applicationDraft())->entries();
        const auto inverse = qobject_cast<devour::app::InverseSplitDraft*>(controller_->inverseDraft())->entries();
        blockStorage();
        const bool resetResult = controller_->reset();
        const bool refused = !resetResult && sitePolicyUnchanged() && policyChanges_ == 0 &&
            qobject_cast<devour::app::ApplicationSplitDraft*>(controller_->applicationDraft())->entries() == before &&
            qobject_cast<devour::app::InverseSplitDraft*>(controller_->inverseDraft())->entries() == inverse;
        restoreStorage();
        reload();
        return refused && sitePolicyUnchanged() &&
            qobject_cast<devour::app::ApplicationSplitDraft*>(controller_->applicationDraft())->entries() == before &&
            qobject_cast<devour::app::InverseSplitDraft*>(controller_->inverseDraft())->entries() == inverse;
    }

    Q_INVOKABLE void blockStorage()
    {
        if (storageBlocked_) qFatal("Storage is already blocked");
        const auto parent = QFileInfo(settingsPath()).absolutePath();
        QFile file(settingsPath());
        if (!file.open(QIODevice::ReadOnly)) qFatal("Cannot read reset fixture");
        savedSettings_ = file.readAll();
        file.close();
        if (!file.remove() || !QDir().rmdir(parent)) qFatal("Cannot prepare reset failure fixture");
        QFile blocker(parent);
        if (!blocker.open(QIODevice::WriteOnly)) qFatal("Cannot block reset fixture parent");
        blocker.close();
        storageBlocked_ = true;
    }

    Q_INVOKABLE void restoreStorage()
    {
        if (!storageBlocked_) return;
        const auto parent = QFileInfo(settingsPath()).absolutePath();
        QFile blocker(parent);
        QFile file(settingsPath());
        if (!blocker.remove() || !QDir().mkdir(parent) || !file.open(QIODevice::WriteOnly))
            qFatal("Cannot restore reset fixture parent");
        if (file.write(savedSettings_) != savedSettings_.size()) qFatal("Cannot restore reset fixture data");
        file.close();
        savedSettings_.clear();
        storageBlocked_ = false;
    }

    Q_INVOKABLE bool setLanguage(const QString& language)
    {
        if (translator_) QCoreApplication::removeTranslator(translator_.get());
        translator_ = std::make_unique<QTranslator>();
        if (!translator_->load(QStringLiteral(":/devour/i18n/devour_") + language + QStringLiteral(".qm")))
            return false;
        QCoreApplication::installTranslator(translator_.get());
        engine_->retranslate();
        return true;
    }

    Q_INVOKABLE bool saveScreenshot(QObject* object, const QString& name)
    {
        auto* item = qobject_cast<QQuickItem*>(object);
        if (!item || !item->window() || QFileInfo(name).fileName() != name || !name.endsWith(".png")) return false;
        const auto path = QDir(QString::fromUtf8(DEVOUR_SPLIT_TEST_ROOT)).filePath(name);
        // Render a fresh isolated frame after locale and layout changes.
        QEventLoop settle;
        item->setVisible(false);
        QTimer::singleShot(40, &settle, &QEventLoop::quit);
        settle.exec();
        item->setVisible(true);
        QTimer::singleShot(80, &settle, &QEventLoop::quit);
        settle.exec();
        const auto grab = item->grabToImage(QSize(static_cast<int>(item->width()), static_cast<int>(item->height())));
        if (!grab) return false;
        QEventLoop loop;
        QTimer deadline;
        deadline.setSingleShot(true);
        connect(grab.data(), &QQuickItemGrabResult::ready, &loop, &QEventLoop::quit);
        connect(&deadline, &QTimer::timeout, &loop, &QEventLoop::quit);
        deadline.start(2000);
        loop.exec();
        return !grab->image().isNull() && grab->saveToFile(path);
    }

signals:
    void fixtureChanged();
    void countersChanged();

private:
    QString settingsPath() const { return directory_.filePath(QStringLiteral("settings/split.ini")); }
    QQmlEngine* engine_;
    QTemporaryDir directory_;
    std::shared_ptr<devour::app::SplitTunnelSettings> shared_;
    std::unique_ptr<devour::app::SplitTunnelController> controller_;
    std::unique_ptr<QTranslator> translator_;
    int policyChanges_{0};
    int dnsCalls_{0};
    QByteArray savedSettings_;
    bool storageBlocked_{false};
};

class ApplicationSplitSetup final : public QObject {
    Q_OBJECT
public slots:
    void applicationAvailable()
    {
        const QDir fonts(QDir(qEnvironmentVariable("WINDIR", QStringLiteral("C:/Windows")))
                             .filePath(QStringLiteral("Fonts")));
        for (const auto* face : {"segoeui.ttf", "segoeuib.ttf", "seguisb.ttf", "Nirmala.ttc", "msyh.ttc"}) {
            if (QFontDatabase::addApplicationFont(fonts.filePath(QString::fromLatin1(face))) < 0)
                qFatal("Split layout tests require installed Windows UI fonts");
        }
        QGuiApplication::setFont(QFont(QStringLiteral("Segoe UI"), 9));
    }

    void qmlEngineAvailable(QQmlEngine* engine)
    {
        engine->rootContext()->setContextProperty(QStringLiteral("splitTest"), new ApplicationSplitTestDriver(engine));
    }
};

} // namespace

QUICK_TEST_MAIN_WITH_SETUP(application_split, ApplicationSplitSetup)
#include "ApplicationSplitQuickTest.moc"
