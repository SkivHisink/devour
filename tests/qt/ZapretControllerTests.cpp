#include "app/ZapretController.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPointer>
#include <QTemporaryDir>
#include <QTest>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shlobj.h>
#endif

#include <string_view>

namespace {

using devour::app::ZapretController;

bool writeFile(const QString& path, const QByteArray& contents)
{
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(contents) == contents.size();
}

QByteArray readFile(const QString& path)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray{};
}

bool prepareBundle(const QString& path)
{
    const QDir bundle(path);
    return bundle.mkpath("bin") && bundle.mkpath("lists") &&
        writeFile(bundle.filePath("bin/winws.exe"), "not a runnable program") &&
        writeFile(bundle.filePath("lists/sample hosts.txt"), "example.invalid\n");
}

class CheckReply final : public QNetworkReply {
public:
    CheckReply(QNetworkAccessManager::Operation operation, const QNetworkRequest& request, int& cancellations,
        QObject* parent)
        : QNetworkReply(parent), cancellations_(cancellations)
    {
        setOperation(operation);
        setRequest(request);
        setUrl(request.url());
        open(QIODevice::ReadOnly);
    }

    void abort() override
    {
        if (isFinished()) return;
        ++cancellations_;
        // A cancelled request can already carry HTTP headers.
        finish(204, OperationCanceledError);
    }

    void finish(int status, NetworkError error = NoError)
    {
        if (status) setAttribute(QNetworkRequest::HttpStatusCodeAttribute, status);
        if (error != NoError) setError(error, QStringLiteral("Simulated network result"));
        setFinished(true);
        emit finished();
    }

private:
    qint64 readData(char*, qint64) override { return -1; }
    int& cancellations_;
};

class CheckNetwork final : public QNetworkAccessManager {
public:
    int requests = 0;
    int cancellations = 0;
    QPointer<CheckReply> reply;

protected:
    QNetworkReply* createRequest(Operation operation, const QNetworkRequest& request, QIODevice*) override
    {
        ++requests;
        reply = new CheckReply(operation, request, cancellations, this);
        return reply.data();
    }
};

class ZapretControllerTests final : public QObject {
    Q_OBJECT

private slots:
    void opensLocalProfilesAndResolvesBundleInputs();
    void rejectsUnsupportedProfiles_data();
    void rejectsUnsupportedProfiles();
    void savesSelectionAndKeepsItWhenReplacementIsInvalid();
    void createsAndEditsCustomProfiles();
    void appliesProfilesWhileRunningAndRestoresOnFailure();
    void stopsOnlyItsOwnedProcessWhenModIsDisabled();
    void opensProfilesInSuppliedBundle();
    void acceptsAndPersistsOnlyHttpsCheckUrls();
    void checksCurrentConnectionAndDiscardsOldResults();
    void picksStableProfileAndRestoresOnFailureOrCancel();
};

void ZapretControllerTests::opensLocalProfilesAndResolvesBundleInputs()
{
    QTemporaryDir directory(QDir::temp().filePath("Devour zapret tests-XXXXXX"));
    QVERIFY(directory.isValid());
    const QDir bundle(QDir(directory.path()).canonicalPath());
    QVERIFY(prepareBundle(bundle.path()));
    QVERIFY(writeFile(bundle.filePath("general.bat"),
        "@echo off\r\n"
        "call side-effect-must-not-run.bat\r\n"
        "start \"Test strategy\" /min \"%BIN%winws.exe\" --wf-tcp=443 ^\r\n"
        "--hostlist=\"%LISTS%sample hosts.txt\" --new ^\r\n"));
    const auto profile = ZapretController::readLaunchProfile(bundle.path(), "general.bat");
    QVERIFY(profile);
    QCOMPARE(profile->executable, bundle.filePath("bin/winws.exe"));
    QCOMPARE(profile->workingDirectory, bundle.filePath("bin"));
    QCOMPARE(profile->arguments, (QStringList{"--wf-tcp=443",
        "--hostlist=" + bundle.filePath("lists/sample hosts.txt"), "--new"}));
}

void ZapretControllerTests::rejectsUnsupportedProfiles_data()
{
    QTest::addColumn<QByteArray>("batch");
    const QByteArray launch = "start \"Test strategy\" /min \"%BIN%winws.exe\" ";
    QTest::newRow("alternate image") << QByteArray("start \"Test\" /min \"%BIN%winws2.exe\" --new");
    QTest::newRow("shell tail") << QByteArray(launch + "--new & echo bad");
    QTest::newRow("unknown expansion") << QByteArray(launch + "--wf-tcp=%GameFilterTCP%");
    QTest::newRow("external path") << QByteArray(launch + "--hostlist=\"C:/hosts.txt\"");
    QTest::newRow("external launcher configuration") << QByteArray(launch + "@C:/configuration.txt");
    QTest::newRow("traversal") << QByteArray(launch + "--hostlist=\"%LISTS%../outside.txt\"");
    QTest::newRow("unrecognized option") << QByteArray(launch + "--help");
    QTest::newRow("resource mismatch") << QByteArray(launch + "--hostlist=\"%BIN%winws.exe\"");
    QTest::newRow("missing resource") << QByteArray(launch + "--hostlist=\"%LISTS%missing.txt\"");
    QTest::newRow("interrupted continuation") << QByteArray(launch + "--new ^\n\n--wf-tcp=443");
    QTest::newRow("multiple starts") << QByteArray(launch + "--new\n" + launch + "--new");
}

void ZapretControllerTests::rejectsUnsupportedProfiles()
{
    QFETCH(QByteArray, batch);
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QDir bundle(QDir(directory.path()).canonicalPath());
    QVERIFY(prepareBundle(bundle.path()));
    QVERIFY(writeFile(bundle.filePath("general.bat"), batch));
    QVERIFY(!ZapretController::readLaunchProfile(bundle.path(), "general.bat"));
    QVERIFY(!ZapretController::readLaunchProfile(bundle.path(), "../general.bat"));
}

void ZapretControllerTests::savesSelectionAndKeepsItWhenReplacementIsInvalid()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QDir bundle(QDir(directory.path()).canonicalPath());
    const auto settings = bundle.filePath("zapret.ini");
    ZapretController controller(settings);
    if (!controller.supported()) QSKIP("Zapret launch configuration is Windows-only.");
    QVERIFY(prepareBundle(bundle.path()));
    const QByteArray profile = "start \"Test\" /min \"%BIN%winws.exe\" --wf-tcp=443";
    QVERIFY(writeFile(bundle.filePath("general.bat"), profile));
    QVERIFY(writeFile(bundle.filePath("general (Other).bat"), profile));
    QVERIFY(writeFile(bundle.filePath("general (Unsupported).bat"), "echo not a winws profile"));
    controller.chooseDirectory(QUrl::fromLocalFile(bundle.path()));
    QCOMPARE(controller.profiles().size(), 2);
    QCOMPARE(controller.selectedProfile(), QString("general.bat"));
    controller.selectProfile("general (Other).bat");
    controller.chooseDirectory(QUrl::fromLocalFile(bundle.filePath("invalid")));
    QCOMPARE(controller.error(), QString("directory"));
    QCOMPARE(controller.selectedProfile(), QString("general (Other).bat"));
    controller.start(); // the mod has not enabled the runtime
    QVERIFY(!controller.running());
    QCOMPARE(controller.error(), QString("directory"));
    const ZapretController reopened(settings);
    QCOMPARE(reopened.selectedProfile(), QString("general (Other).bat"));
}

void ZapretControllerTests::opensProfilesInSuppliedBundle()
{
    const auto directory = qEnvironmentVariable("DEVOUR_TEST_ZAPRET_BUNDLE");
    if (directory.isEmpty()) QSKIP("Set DEVOUR_TEST_ZAPRET_BUNDLE to inspect a local winws bundle.");
    const QDir bundle(directory);
    const auto profiles = bundle.entryList({"general*.bat"}, QDir::Files, QDir::Name);
    QVERIFY(!profiles.isEmpty());
    for (const auto& file : profiles) {
        QVERIFY2(ZapretController::readLaunchProfile(directory, file).has_value(), qPrintable(file));
    }
    qInfo("Read %lld profiles without launching winws.", static_cast<long long>(profiles.size()));
}

void ZapretControllerTests::createsAndEditsCustomProfiles()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QDir bundle(QDir(directory.path()).canonicalPath());
    const auto settings = bundle.filePath("zapret.ini");
    ZapretController controller(settings);
    if (!controller.supported()) QSKIP("Zapret profile settings are Windows-only.");
    QVERIFY(prepareBundle(bundle.path()));
    controller.chooseDirectory(QUrl::fromLocalFile(bundle.path()));
    QCOMPARE(controller.directory(), bundle.path());
    QVERIFY(controller.profiles().isEmpty());

    const QString arguments = "--wf-tcp=443\n--hostlist=\"%LISTS%sample hosts.txt\"";
    QVERIFY(controller.saveCustomProfile({}, "My profile", arguments));
    const auto id = controller.selectedProfile();
    QVERIFY(id.startsWith("custom:"));
    QCOMPARE(controller.profiles(), QStringList{id});
    QCOMPARE(controller.profileArgumentsText(id), arguments);
    QCOMPARE(controller.profileOptions().front().toMap().value("name").toString(), "My profile");
    QVERIFY(controller.profileOptions().front().toMap().value("custom").toBool());
    QVERIFY(!controller.saveCustomProfile({}, "MY PROFILE", arguments));
    QCOMPARE(controller.error(), "profile_name");
    QVERIFY(!controller.saveCustomProfile(id, "<b>Rich text</b>", arguments));
    QCOMPARE(controller.error(), "profile_name");
    QVERIFY(!controller.saveCustomProfile(id, "Broken", "--hostlist=\"%LISTS%../outside.txt\""));
    QCOMPARE(controller.error(), "configuration");
    QCOMPARE(controller.profileArgumentsText(id), arguments);

    const QByteArray original = "start \"Test\" /min \"%BIN%winws.exe\" --wf-tcp=443";
    const auto builtin = bundle.filePath("general.bat");
    QVERIFY(writeFile(builtin, original));
    controller.refresh();
    QCOMPARE(controller.profileArgumentsText("general.bat"), "--wf-tcp=443");
    QVERIFY(!controller.saveCustomProfile("general.bat", "My copy", "--wf-tcp=80"));
    QVERIFY(controller.saveCustomProfile(id, "My changed profile", "--wf-tcp=80"));
    QCOMPARE(controller.selectedProfile(), id);
    QCOMPARE(readFile(builtin), original);

    const ZapretController reopened(settings);
    QCOMPARE(reopened.selectedProfile(), id);
    QCOMPARE(reopened.profileArgumentsText(id), "--wf-tcp=80");
    QCOMPARE(reopened.profileOptions().back().toMap().value("name").toString(), "My changed profile");
}

void ZapretControllerTests::appliesProfilesWhileRunningAndRestoresOnFailure()
{
#ifdef _WIN32
    if (!IsUserAnAdmin()) QSKIP("Run the inert launch test from an already elevated shell.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QDir bundle(QDir(directory.path()).canonicalPath());
    QVERIFY(bundle.mkpath("bin"));
    QVERIFY(QFile::copy(QCoreApplication::applicationFilePath(), bundle.filePath("bin/winws.exe")));
    QVERIFY(writeFile(bundle.filePath("general.bat"), "start \"Test\" /min \"%BIN%winws.exe\" --wf-tcp=443"));
    const auto marker = bundle.filePath("bin/inert-launch.txt");
    ZapretController controller(bundle.filePath("zapret.ini"));
    controller.chooseDirectory(QUrl::fromLocalFile(bundle.path()));
    controller.setEnabled(true);
    controller.start();
    if (controller.error() == "already_running") QSKIP("A separate Zapret process is active.");
    QVERIFY2(controller.running(), qPrintable(controller.error()));
    QTRY_COMPARE_WITH_TIMEOUT(readFile(marker), QByteArray{"--wf-tcp=443"}, 5000);
    QCOMPARE(controller.activeProfile(), "general.bat");

    QVERIFY(controller.saveCustomProfile({}, "Custom", "--wf-tcp=80"));
    const auto custom = controller.selectedProfile();
    QCOMPARE(controller.activeProfile(), "general.bat");
    QVERIFY(controller.applyPending());
    controller.applyProfile();
    QTRY_VERIFY_WITH_TIMEOUT(!controller.busy(), 5000);
    QCOMPARE(controller.activeProfile(), custom);
    QVERIFY(!controller.applyPending());
    QCOMPARE(readFile(marker), QByteArray{"--wf-tcp=80"});

    QVERIFY(controller.saveCustomProfile(custom, "Custom", "--wf-tcp=82"));
    QCOMPARE(controller.activeProfile(), custom);
    QCOMPARE(controller.selectedProfile(), custom);
    QVERIFY(controller.applyPending());
    controller.applyProfile();
    QTRY_VERIFY_WITH_TIMEOUT(!controller.busy(), 5000);
    QCOMPARE(readFile(marker), QByteArray{"--wf-tcp=82"});

    QVERIFY(controller.saveCustomProfile({}, "Startup failure", "--wf-tcp=81"));
    controller.applyProfile();
    QTRY_VERIFY_WITH_TIMEOUT(!controller.busy(), 5000);
    QCOMPARE(controller.error(), "switch_restored");
    QCOMPARE(controller.activeProfile(), custom);
    QCOMPARE(readFile(marker), QByteArray{"--wf-tcp=82"});

    controller.selectProfile("general.bat");
    bool disabledDuringStop = false;
    const auto interruption = QObject::connect(&controller, &ZapretController::changed, &controller, [&] {
        if (controller.busy() && controller.activeProfile() == custom && !disabledDuringStop) {
            disabledDuringStop = true;
            controller.setEnabled(false);
        }
    });
    controller.applyProfile();
    QTRY_VERIFY_WITH_TIMEOUT(!controller.running() && !controller.busy(), 5000);
    QObject::disconnect(interruption);
    QVERIFY(disabledDuringStop);
    QVERIFY(controller.activeProfile().isEmpty());
    QCOMPARE(readFile(marker), QByteArray{"--wf-tcp=82"});
#else
    QSKIP("Inert winws launch test requires Windows.");
#endif
}

void ZapretControllerTests::stopsOnlyItsOwnedProcessWhenModIsDisabled()
{
#ifdef _WIN32
    if (!IsUserAnAdmin()) QSKIP("Run the inert launch test from an already elevated shell.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QDir bundle(QDir(directory.path()).canonicalPath());
    QVERIFY(bundle.mkpath("bin"));
    QVERIFY(QFile::copy(QCoreApplication::applicationFilePath(), bundle.filePath("bin/winws.exe")));
    QVERIFY(writeFile(bundle.filePath("general.bat"), "start \"Test\" /min \"%BIN%winws.exe\" --wf-tcp=443"));
    ZapretController controller(bundle.filePath("zapret.ini"));
    controller.chooseDirectory(QUrl::fromLocalFile(bundle.path()));
    controller.setEnabled(true);
    controller.start();
    if (controller.error() == "already_running") QSKIP("A separate Zapret process is active.");
    QVERIFY2(controller.running(), qPrintable(controller.error()));
    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(bundle.filePath("bin/inert-launch.txt")), 5000);
    controller.setEnabled(false);
    QTRY_VERIFY_WITH_TIMEOUT(!controller.running(), 5000);
    QVERIFY(controller.error().isEmpty());
#else
    QSKIP("Inert winws launch test requires Windows.");
#endif
}

void ZapretControllerTests::acceptsAndPersistsOnlyHttpsCheckUrls()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const auto settings = QDir(directory.path()).filePath("zapret.ini");
    CheckNetwork network;
    ZapretController controller(settings, nullptr, &network);
    QCOMPARE(controller.checkState(), "unconfigured");
    QVERIFY(controller.checkUrl().isEmpty());
    QVERIFY(controller.setCheckUrl("  https://example.invalid/status  "));
    QCOMPARE(controller.checkState(), "idle");
    QCOMPARE(controller.checkUrl(), "https://example.invalid/status");
    const QStringList invalid{
        "http://example.invalid", "https:///empty-host", "https://user:password@example.invalid",
        "https://@example.invalid", "https://example.invalid/#section", "https://example.invalid/#",
        "https://example.invalid/bad path", "https://example.invalid/" + QString(2048, u'x'),
    };
    for (const auto& url : invalid) {
        QVERIFY2(!controller.setCheckUrl(url), qPrintable(url));
        QCOMPARE(controller.error(), "check_url");
        QCOMPARE(controller.checkUrl(), "https://example.invalid/status");
    }
    const ZapretController reopened(settings, nullptr, &network);
    QCOMPARE(reopened.checkUrl(), "https://example.invalid/status");
    QVERIFY(controller.setCheckUrl(""));
    QCOMPARE(controller.checkState(), "unconfigured");
    QCOMPARE(controller.checkStatusCode(), 0);
    const ZapretController cleared(settings, nullptr, &network);
    QVERIFY(cleared.checkUrl().isEmpty());
    QCOMPARE(network.requests, 0);
}

void ZapretControllerTests::checksCurrentConnectionAndDiscardsOldResults()
{
#ifdef _WIN32
    if (!IsUserAnAdmin()) QSKIP("Run the inert launch test from an already elevated shell.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QDir bundle(QDir(directory.path()).canonicalPath());
    QVERIFY(bundle.mkpath("bin"));
    QVERIFY(QFile::copy(QCoreApplication::applicationFilePath(), bundle.filePath("bin/winws.exe")));
    QVERIFY(writeFile(bundle.filePath("general.bat"), "start \"Test\" /min \"%BIN%winws.exe\" --wf-tcp=443"));
    QVERIFY(writeFile(bundle.filePath("general (Other).bat"), "start \"Test\" /min \"%BIN%winws.exe\" --wf-tcp=80"));
    CheckNetwork network;
    ZapretController controller(bundle.filePath("zapret.ini"), nullptr, &network);
    QVERIFY(controller.setCheckUrl("https://example.invalid/status"));
    controller.chooseDirectory(QUrl::fromLocalFile(bundle.path()));
    controller.setEnabled(true);
    QCOMPARE(network.requests, 0);
    controller.start();
    if (controller.error() == "already_running") QSKIP("A separate Zapret process is active.");
    QVERIFY2(controller.running(), qPrintable(controller.error()));
    QTRY_COMPARE_WITH_TIMEOUT(network.requests, 1, 4000);
    QCOMPARE(controller.checkState(), "checking");
    QCOMPARE(network.reply->operation(), QNetworkAccessManager::HeadOperation);
    const auto firstRequest = network.reply->request();
    QCOMPARE(firstRequest.url(), QUrl("https://example.invalid/status"));
    QCOMPARE(firstRequest.attribute(QNetworkRequest::RedirectPolicyAttribute).toInt(),
        int(QNetworkRequest::ManualRedirectPolicy));
    QCOMPARE(firstRequest.attribute(QNetworkRequest::CookieLoadControlAttribute).toInt(), int(QNetworkRequest::Manual));
    QCOMPARE(firstRequest.attribute(QNetworkRequest::CookieSaveControlAttribute).toInt(), int(QNetworkRequest::Manual));
    QCOMPARE(firstRequest.attribute(QNetworkRequest::AuthenticationReuseAttribute).toInt(), int(QNetworkRequest::Manual));

    controller.selectProfile("general (Other).bat");
    QCOMPARE(controller.activeProfile(), "general.bat");
    QCOMPARE(controller.checkState(), "checking");
    QCOMPARE(network.requests, 1);
    network.reply->finish(204);
    QCOMPARE(controller.checkState(), "checking");
    QCOMPARE(controller.checkSamples(), 1);
    QCOMPARE(controller.checkSuccesses(), 1);
    QTRY_COMPARE_WITH_TIMEOUT(network.requests, 2, 4000);
    network.reply->finish(503, QNetworkReply::ServiceUnavailableError);
    QCOMPARE(controller.checkState(), "checking");
    QTRY_COMPARE_WITH_TIMEOUT(network.requests, 3, 4000);
    network.reply->finish(204);
    QCOMPARE(controller.checkState(), "intermittent");
    QCOMPARE(controller.checkSamples(), 3);
    QCOMPARE(controller.checkSuccesses(), 2);

    QVERIFY(controller.setCheckUrl("https://example.invalid/next"));
    QTRY_COMPARE_WITH_TIMEOUT(network.requests, 4, 4000);
    controller.applyProfile();
    QCOMPARE(network.cancellations, 1);
    QCOMPARE(controller.checkState(), "idle");
    QCOMPARE(controller.checkStatusCode(), 0);
    QCOMPARE(controller.checkSamples(), 0);
    QTRY_COMPARE_WITH_TIMEOUT(network.requests, 5, 4000);
    QCOMPARE(controller.activeProfile(), "general (Other).bat");
    for (int request = 5; request <= 7; ++request) {
        QTRY_COMPARE_WITH_TIMEOUT(network.requests, request, 4000);
        network.reply->finish(302);
    }
    QCOMPARE(controller.checkState(), "http_error");
    QCOMPARE(controller.checkStatusCode(), 302);
    QCOMPARE(controller.activeProfile(), "general (Other).bat");

    QVERIFY(controller.setCheckUrl("https://example.invalid/unreachable"));
    for (int request = 8; request <= 10; ++request) {
        QTRY_COMPARE_WITH_TIMEOUT(network.requests, request, 4000);
        network.reply->finish(204, QNetworkReply::OperationCanceledError);
    }
    QCOMPARE(controller.checkState(), "unreachable");
    QCOMPARE(controller.checkStatusCode(), 0);
    QCOMPARE(controller.activeProfile(), "general (Other).bat");

    QVERIFY(controller.setCheckUrl("https://example.invalid/still-checking"));
    QTRY_COMPARE_WITH_TIMEOUT(network.requests, 11, 4000);
    controller.setEnabled(false);
    QCOMPARE(network.cancellations, 2);
    QCOMPARE(controller.checkState(), "idle");
    QCOMPARE(controller.checkStatusCode(), 0);
    QTRY_VERIFY_WITH_TIMEOUT(!controller.running(), 5000);
    QCOMPARE(network.requests, 11);
#else
    QSKIP("Inert winws launch test requires Windows.");
#endif
}

void ZapretControllerTests::picksStableProfileAndRestoresOnFailureOrCancel()
{
#ifdef _WIN32
    if (!IsUserAnAdmin()) QSKIP("Run the inert launch test from an already elevated shell.");
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QDir bundle(QDir(directory.path()).canonicalPath());
    QVERIFY(bundle.mkpath("bin"));
    QVERIFY(QFile::copy(QCoreApplication::applicationFilePath(), bundle.filePath("bin/winws.exe")));
    const QString first = QStringLiteral("general.bat");
    const QString other = QStringLiteral("general (Other).bat");
    QVERIFY(writeFile(bundle.filePath(first), "start \"Test\" /min \"%BIN%winws.exe\" --wf-tcp=443"));
    QVERIFY(writeFile(bundle.filePath(other), "start \"Test\" /min \"%BIN%winws.exe\" --wf-tcp=80"));
    QVERIFY(writeFile(bundle.filePath("general (Broken).bat"), "start \"Test\" /min \"%BIN%winws.exe\" --wf-tcp=81"));
    const auto settings = bundle.filePath("zapret.ini");
    CheckNetwork network;
    ZapretController controller(settings, nullptr, &network);
    controller.chooseDirectory(QUrl::fromLocalFile(bundle.path()));
    controller.setEnabled(true);
    QVERIFY(!controller.canTune());
    QVERIFY(controller.setCheckUrl("https://example.invalid/status"));
    QVERIFY(controller.canTune());

    controller.tuneProfiles();
    QVERIFY(controller.tuning());
    QCOMPARE(controller.tuningTotal(), 3);
    int request = 0;
    for (const auto& profile : {first, other}) {
        for (int sample = 0; sample < controller.checkSampleTarget(); ++sample) {
            ++request;
            QTRY_VERIFY_WITH_TIMEOUT(network.requests == request || controller.error() == "already_running", 4000);
            if (controller.error() == "already_running") QSKIP("A separate Zapret process is active.");
            QCOMPARE(controller.activeProfile(), profile);
            QCOMPARE(controller.selectedProfile(), first);
            QCOMPARE(controller.checkSamples(), sample);
            network.reply->finish(profile == first && sample == 0 ? 503 : 204);
        }
    }
    QTRY_COMPARE_WITH_TIMEOUT(controller.tuningState(), "selected", 4000);
    QCOMPARE(controller.selectedProfile(), other);
    QCOMPARE(controller.activeProfile(), other);
    QCOMPARE(controller.tuningBestSuccesses(), 3);
    {
        const ZapretController reloaded(settings);
        QCOMPARE(reloaded.selectedProfile(), other);
    }

    // Both profiles are stable. Keep the current one and relaunch it after the last trial.
    controller.tuneProfiles();
    for (const auto& profile : {other, first}) {
        for (int sample = 0; sample < controller.checkSampleTarget(); ++sample) {
            ++request;
            QTRY_COMPARE_WITH_TIMEOUT(network.requests, request, 4000);
            QCOMPARE(controller.activeProfile(), profile);
            network.reply->finish(204);
        }
    }
    QTRY_COMPARE_WITH_TIMEOUT(controller.tuningState(), "selected", 4000);
    QCOMPARE(controller.activeProfile(), other);
    QCOMPARE(controller.selectedProfile(), other);

    // One success is insufficient. Restore the process and keep the un-applied selection.
    controller.selectProfile(first);
    controller.tuneProfiles();
    for (const auto& profile : {other, first}) {
        for (int sample = 0; sample < controller.checkSampleTarget(); ++sample) {
            ++request;
            QTRY_COMPARE_WITH_TIMEOUT(network.requests, request, 4000);
            QCOMPARE(controller.activeProfile(), profile);
            network.reply->finish(sample == 0 ? 204 : 503);
        }
    }
    QTRY_COMPARE_WITH_TIMEOUT(controller.tuningState(), "no_winner", 4000);
    QCOMPARE(controller.activeProfile(), other);
    QCOMPARE(controller.selectedProfile(), first);

    controller.tuneProfiles();
    for (int sample = 0; sample < controller.checkSampleTarget(); ++sample) {
        ++request;
        QTRY_COMPARE_WITH_TIMEOUT(network.requests, request, 4000);
        QCOMPARE(controller.activeProfile(), other);
        network.reply->finish(204);
    }
    ++request;
    QTRY_COMPARE_WITH_TIMEOUT(network.requests, request, 4000);
    QCOMPARE(controller.activeProfile(), first);
    const auto cancellations = network.cancellations;
    QVERIFY(!controller.setCheckUrl("https://example.invalid/changed"));
    controller.cancelTuning();
    QCOMPARE(network.cancellations, cancellations + 1);
    QTRY_COMPARE_WITH_TIMEOUT(controller.tuningState(), "cancelled", 4000);
    QCOMPARE(controller.activeProfile(), other);
    QCOMPARE(controller.selectedProfile(), first);
    controller.stop();
    QTRY_VERIFY_WITH_TIMEOUT(!controller.running(), 4000);
#else
    QSKIP("Inert winws launch test requires Windows.");
#endif
}

} // namespace

int main(int argc, char** argv)
{
#ifdef _WIN32
    // This executable also acts as the inert winws process in the native test.
    if (argc == 2 && (std::string_view(argv[1]) == "--wf-tcp=443" || std::string_view(argv[1]) == "--wf-tcp=80" ||
        std::string_view(argv[1]) == "--wf-tcp=81" || std::string_view(argv[1]) == "--wf-tcp=82")) {
        if (!writeFile("inert-launch.txt", argv[1]) || std::string_view(argv[1]) == "--wf-tcp=81") return 1;
        Sleep(20000);
        return 0;
    }
#endif
    const QCoreApplication app(argc, argv);
    ZapretControllerTests tests;
    return QTest::qExec(&tests, argc, argv);
}

#include "ZapretControllerTests.moc"
