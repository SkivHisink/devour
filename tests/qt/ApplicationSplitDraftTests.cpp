#include "app/ApplicationSplitDraft.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QScopeGuard>
#include <QSettings>
#include <QTemporaryDir>
#include <QThread>
#include <QUrl>
#include <QVariant>
#include <QVariantMap>

#include <array>
#include <chrono>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#include "agent/windows/WindowsSplitApplicationIdentity.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace {

using devour::app::ApplicationSplitDraft;
constexpr auto DraftKey = "splitTunnel/applicationDraftV1";

void expect(const bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

QString fixtureFile(QTemporaryDir& directory, const QString& name = QStringLiteral("settings.ini"))
{
    expect(directory.isValid(), "isolated draft directory is unavailable");
    return directory.filePath(name);
}

QString encoded(const QJsonValue& entries, const QJsonValue& mode = QStringLiteral("exclude"),
    const QJsonValue& version = 1)
{
    return QString::fromUtf8(QJsonDocument(QJsonObject{{QStringLiteral("version"), version},
        {QStringLiteral("mode"), mode}, {QStringLiteral("entries"), entries}}).toJson(QJsonDocument::Compact));
}

void store(const QString& file, const QVariant& value)
{
    QSettings settings(file, QSettings::IniFormat);
    settings.setValue(QString::fromLatin1(DraftKey), value);
    settings.sync();
    expect(settings.status() == QSettings::NoError, "isolated draft fixture was not saved");
}

QVariant stored(const QString& file)
{
    QSettings settings(file, QSettings::IniFormat);
    return settings.value(QString::fromLatin1(DraftKey));
}

void newDraftNeverClaimsRoutingAndDoesNotWriteOnRead()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    ApplicationSplitDraft draft(file);
    expect(!draft.routingAvailable() && draft.mode() == QStringLiteral("exclude") &&
        draft.entries().isEmpty() && !draft.invalidStoredDraft(), "new draft has unsafe defaults");
    expect(!QFile::exists(file), "reading an absent draft wrote preferences");
#ifdef _WIN32
    expect(draft.editable(), "Windows draft editing is unavailable");
#else
    expect(!draft.editable() && draft.setMode("include") == "unavailable" &&
        draft.addExecutable("C:\\Test\\app.exe") == "unavailable" &&
        draft.removeEntry(0) == "unavailable" && draft.clear() == "unavailable" && !QFile::exists(file),
        "unsupported platform mutated draft preferences");
#endif
}

void reportsUnavailableExecutablePerAppAndRecognizesASquirrelUpdate()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    ApplicationSplitDraft draft(file);
    if (!draft.editable()) return;
    const auto makeImage = [&](const QString& name) {
        const QFileInfo target(directory.filePath(name));
        expect(QDir().mkpath(target.absolutePath()), "create executable fixture directory");
        QFile image(target.absoluteFilePath());
        expect(image.open(QIODevice::WriteOnly), "create executable fixture");
        expect(image.write("fixture") == 7, "write executable fixture");
    };
    makeImage(QStringLiteral("app.exe"));
    makeImage(QStringLiteral("AppData/Local/Desk/Update.exe"));
    makeImage(QStringLiteral("AppData/Local/Desk/app-2.10.0/Desk.exe"));
    makeImage(QStringLiteral("AppData/Local/Desk/app-3.0.0/Other.exe"));
    makeImage(QStringLiteral("AppData/Local/Other/app-2.10.0/Desk.exe"));
    makeImage(QStringLiteral("relocated/Desk/Update.exe"));
    makeImage(QStringLiteral("relocated/Desk/app-2.10.0/Desk.exe"));
    const auto present = ApplicationSplitDraft::canonicalExecutable(directory.filePath(QStringLiteral("app.exe")));
    const auto missing = ApplicationSplitDraft::canonicalExecutable(directory.filePath(QStringLiteral("missing.exe")));
    const auto oldVersion = ApplicationSplitDraft::canonicalExecutable(
        directory.filePath(QStringLiteral("AppData/Local/Desk/app-2.9.0/Desk.exe")));
    expect(draft.addExecutable(present).isEmpty() && draft.addExecutable(missing).isEmpty() &&
            draft.addExecutable(oldVersion).isEmpty(), "save app warning fixture");
    expect(draft.property("unavailableEntries").toStringList() == QStringList{missing},
        "missing executable warning is absent or treats a Squirrel upgrade as missing");
    expect(draft.entries() == QStringList{present, missing, oldVersion}, "runtime check rewrote saved executable paths");
#ifdef _WIN32
    const auto identity = [&](const QString& name) {
        return devour::agent::windowsSplitApplicationId(ApplicationSplitDraft::canonicalExecutable(
            directory.filePath(name)).toUtf8().toStdString());
    };
    const auto latest = identity(QStringLiteral("AppData/Local/Desk/app-2.10.0/Desk.exe"));
    makeImage(QStringLiteral("AppData/Local/Desk/app-2.9.0/Desk.exe"));
    expect(latest && identity(QStringLiteral("AppData/Local/Desk/app-2.9.0/Desk.exe")) == latest,
        "new connect did not prefer the numerically newer executable while the old image remained on disk");
    expect(!identity(QStringLiteral("AppData/Local/Other/app-2.9.0/Desk.exe")),
        "a versioned path without the Squirrel updater marker acquired a new WFP identity");
    const auto relocated = identity(QStringLiteral("relocated/Desk/app-2.10.0/Desk.exe"));
    expect(relocated && identity(QStringLiteral("relocated/Desk/app-2.9.0/Desk.exe")) == relocated && relocated != latest,
        "relocated LocalAppData could not use its own exact app-version identity");
#endif
}

void pathsNormalizePersistAndRemainInactive()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    ApplicationSplitDraft draft(file);
    if (!draft.editable()) return;
    int changes = 0;
    QObject::connect(&draft, &ApplicationSplitDraft::changed, [&] { ++changes; });
    expect(draft.addExecutable(QStringLiteral("c:/Program Files/Example/app.EXE")).isEmpty() &&
        draft.addExecutable(QStringLiteral("D:\\Программы\\Пример.exe")).isEmpty() &&
        draft.addExecutable(QStringLiteral("E:\\应用程序\\程序.exe")).isEmpty(),
        "ordinary absolute executable paths were rejected");
    expect(draft.entries() == QStringList{QStringLiteral("C:\\Program Files\\Example\\app.EXE"),
        QStringLiteral("D:\\Программы\\Пример.exe"), QStringLiteral("E:\\应用程序\\程序.exe")} && changes == 3,
        "normalization changed more than slashes and the drive letter");
    expect(draft.addExecutable(QStringLiteral("C:\\PROGRAM FILES\\example\\APP.exe")) == "duplicate" &&
        draft.addExecutable(QStringLiteral("d:/программы/пример.EXE")) == "duplicate" && changes == 3,
        "case-insensitive executable duplicates were accepted");
    expect(draft.setMode("include").isEmpty() && changes == 4 && !draft.routingAvailable(),
        "changing draft direction advertised live routing");
    ApplicationSplitDraft reloaded(file);
    expect(reloaded.entries() == draft.entries() && reloaded.mode() == "include" &&
        !reloaded.invalidStoredDraft() && !reloaded.routingAvailable(), "draft did not round trip locally");
    const auto document = QJsonDocument::fromJson(stored(file).toString().toUtf8()).object();
    expect(document.size() == 3 && document.value("version") == 1 && !document.contains("enabled"),
        "draft storage acquired an activation flag or unversioned schema");
}

void unsafeAndAmbiguousPathFormsAreRejectedWithoutWriting()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    ApplicationSplitDraft draft(file);
    if (!draft.editable()) return;
    QStringList rejected{
        "", "app.exe", "C:app.exe", "\\app.exe", "C:\\", "C:\\.exe",
        "\\\\server\\share\\app.exe", "\\\\?\\C:\\app.exe", "\\\\.\\C:\\app.exe",
        "/usr/bin/app.exe", "1:\\app.exe", " C:\\app.exe", "C:\\app.exe ",
        "C:\\app.exe.", "C:\\app.exe\\", "C:\\\\app.exe", "C:\\.\\app.exe", "C:\\..\\app.exe",
        "C:\\dir\\..\\app.exe", "C:\\dir.\\app.exe", "C:\\dir \\app.exe",
        "C:\\app.exe:stream", "C:\\app.exe:stream.exe", "C:\\dir:stream\\app.exe",
        "C:\\*.exe", "C:\\app?.exe", "C:\\app|other.exe", "C:\\<app>.exe",
        "C:\\%TEMP%\\app.exe", "%TEMP%\\app.exe", "\"C:\\app.exe\"", "\"C:\\app.exe\" --flag",
        "C:\\app.exe --flag", "C:\\app.exe --flag.exe", "C:\\app.exe other.exe", "C:\\app.exe /flag",
        "C:\\app.cmd", "C:\\app.exe.lnk",
        "C:\\app\n.exe", "C:\\app\r.exe", "C:\\app\t.exe", "C:\\app\x7f.exe",
        "C:\\CON.exe", "C:\\prn.exe", "C:\\AUX\\app.exe", "C:\\NUL.txt\\app.exe",
        "C:\\COM1.exe", "C:\\com9.data\\app.exe", "C:\\LPT1.exe", "C:\\lpt9.exe",
        "C:\\CONIN$.exe", "C:\\CONOUT$.exe", "C:\\CLOCK$.exe", "C:\\CON .exe",
        QStringLiteral("C:\\COM¹.exe"), QStringLiteral("C:\\COM².exe"), QStringLiteral("C:\\COM³.exe"),
        QStringLiteral("C:\\LPT¹.exe"), QStringLiteral("C:\\LPT².exe"), QStringLiteral("C:\\LPT³.exe")};
    for (const auto character : {char16_t(0), char16_t(0x0085), char16_t(0x200b), char16_t(0x202e),
        char16_t(0x2066), char16_t(0x2069), char16_t(0x2028), char16_t(0x2029), char16_t(0xd800), char16_t(0xdc00)})
        rejected.append(QStringLiteral("C:\\app") + QChar(character) + QStringLiteral(".exe"));
    rejected.append(QStringLiteral("C:\\app") + QChar(0xd83d) + QChar(0xde00) + QStringLiteral(".exe"));
    int changes = 0;
    QObject::connect(&draft, &ApplicationSplitDraft::changed, [&] { ++changes; });
    for (const auto& path : rejected)
        expect(draft.addExecutable(path) == "invalid", "unsafe executable path was accepted");
    expect(draft.entries().isEmpty() && changes == 0 && !QFile::exists(file),
        "invalid path altered memory, emitted a change or wrote preferences");
    expect(draft.addExecutable("C:\\COM10\\app.exe").isEmpty() &&
        draft.addExecutable("C:\\auxiliary\\application.exe").isEmpty(), "non-device names were rejected");
}

void strictModesRemovalAndClearPreserveSiteSettings()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    {
        QSettings settings(file, QSettings::IniFormat);
        settings.setValue("splitTunnel/enabled", true);
        settings.setValue("splitTunnel/entries", QStringList{"8.8.8.8", "example.test"});
        settings.setValue("other/preference", "unchanged");
        settings.sync();
    }
    ApplicationSplitDraft draft(file);
    if (!draft.editable()) return;
    int changes = 0;
    QObject::connect(&draft, &ApplicationSplitDraft::changed, [&] { ++changes; });
    for (const auto* mode : {"", "off", "Include", " include", "exclude ", "enabled"})
        expect(draft.setMode(QString::fromLatin1(mode)) == "mode", "unknown or trimmed mode was accepted");
    expect(draft.setMode("exclude").isEmpty() && changes == 0 && !stored(file).isValid(),
        "unchanged mode wrote a default draft");
    expect(draft.removeEntry(-1) == "index" && draft.removeEntry(0) == "index" && changes == 0,
        "invalid removal changed an empty list");
    expect(draft.addExecutable("C:\\first.exe").isEmpty() && draft.addExecutable("C:\\second.exe").isEmpty() &&
        draft.setMode("include").isEmpty() && draft.setMode("include").isEmpty() && changes == 3,
        "valid draft mutations or unchanged-mode signals are incorrect");
    expect(draft.removeEntry(2) == "index" && draft.removeEntry(0).isEmpty() &&
        draft.entries() == QStringList{"C:\\second.exe"} && changes == 4, "removal targeted the wrong entry");
    expect(draft.clear().isEmpty() && changes == 5 && draft.mode() == "exclude" && draft.entries().isEmpty() &&
        draft.clear().isEmpty() && changes == 5, "clear did not restore a stable empty default draft");
    ApplicationSplitDraft reloaded(file);
    expect(!reloaded.invalidStoredDraft() && reloaded.mode() == "exclude" && reloaded.entries().isEmpty(),
        "cleared draft was not persisted");
    QSettings settings(file, QSettings::IniFormat);
    expect(settings.value("splitTunnel/enabled").toBool() &&
        settings.value("splitTunnel/entries").toStringList() == QStringList{"8.8.8.8", "example.test"} &&
        settings.value("other/preference").toString() == QStringLiteral("unchanged"),
        "draft edits changed site or unrelated preferences");
}

void countAndPathLengthBoundsAreEnforced()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    ApplicationSplitDraft draft(file);
    if (!draft.editable()) return;
    const QString parent = QStringLiteral("C:\\") + (QString(200, QLatin1Char('d')) + QLatin1Char('\\')).repeated(4);
    const QString longest = parent + QString(213, QLatin1Char('a')) + QStringLiteral(".exe");
    expect(longest.size() == ApplicationSplitDraft::MaximumPathLength && draft.addExecutable(longest).isEmpty(),
        "documented maximum path length was refused");
    expect(draft.addExecutable(longest + QLatin1Char('x')) == "invalid" &&
        draft.addExecutable(parent + QString(214, QLatin1Char('a')) + QStringLiteral(".exe")) == "invalid" &&
        draft.addExecutable(QStringLiteral("C:\\") + QString(252, QLatin1Char('a')) + QStringLiteral(".exe")) == "invalid",
        "overlong executable path was accepted");
    for (int index = 1; index < ApplicationSplitDraft::MaximumEntries; ++index)
        expect(draft.addExecutable(QStringLiteral("C:\\app%1.exe").arg(index)).isEmpty(), "bounded list filled prematurely");
    expect(draft.entries().size() == ApplicationSplitDraft::MaximumEntries &&
        draft.addExecutable("C:\\overflow.exe") == "limit" && draft.addExecutable("c:/APP1.EXE") == "duplicate",
        "full list accepted an overflow or hid an existing duplicate");
    ApplicationSplitDraft reloaded(file);
    expect(!reloaded.invalidStoredDraft() && reloaded.entries() == draft.entries(), "maximum list did not round trip");
    expect(draft.removeEntry(0).isEmpty() && draft.addExecutable("C:\\replacement.exe").isEmpty(),
        "removing from a full list did not free capacity");
}

void malformedAndUnknownStorageIsPreservedUntilClear()
{
    QTemporaryDir directory;
    expect(directory.isValid(), "isolated malformed storage directory is unavailable");
    QJsonArray tooMany;
    for (int index = 0; index <= ApplicationSplitDraft::MaximumEntries; ++index)
        tooMany.append(QStringLiteral("C:\\app%1.exe").arg(index));
    std::vector<QVariant> values{
        QVariant(1), QVariant(true), QVariant(QByteArray("{}")), QVariant(QStringList{"exclude"}),
        QString(), QStringLiteral("{broken"), QStringLiteral("[]"), QStringLiteral("null"),
        QStringLiteral("{}"), encoded(QJsonArray{}, "exclude", 2), encoded(QJsonArray{}, "exclude", "1"),
        encoded(QJsonArray{}, "exclude", true), encoded(QJsonArray{}, "exclude", 1.5),
        encoded(QJsonArray{}, "off"), encoded(QJsonArray{}, 1), encoded(QJsonArray{}, QJsonValue::Null),
        encoded("C:\\app.exe"), encoded(QJsonObject{}), encoded(QJsonArray{1}),
        encoded(QJsonArray{QStringLiteral("C:\\good.exe"), QStringLiteral("relative.exe")}),
        encoded(QJsonArray{QStringLiteral("C:\\App.exe"), QStringLiteral("C:\\app.EXE")}),
        encoded(QJsonArray{QStringLiteral("c:/not-canonical.exe")}), encoded(tooMany),
        encoded(QJsonArray{QStringLiteral("C:\\") + QString(1018, QLatin1Char('a')) + QStringLiteral(".exe")}),
        QStringLiteral("{\"version\":1,\"mode\":\"exclude\",\"entries\":[],\"enabled\":true}"),
        QStringLiteral("{\"version\":1,\"version\":1,\"mode\":\"exclude\",\"entries\":[]}"),
        QStringLiteral("{\"version\":1,\"mode\":\"include\",\"mode\":\"exclude\",\"entries\":[]}"),
        QStringLiteral("{\"version\":1,\"mode\":\"exclude\",\"entries\":[],\"\\u006dode\":\"include\"}"),
        QStringLiteral("{\"version\":1,\"mode\":\"exclude\",\"entries\":[\"C:\\\\app\\ud800.exe\"]}"),
        QStringLiteral("{\"version\":1,\"mode\":\"exclude\",\"entries\":[\"C:\\\\app\\ud83d\\ude00.exe\"]}"),
        QString(640 * 1024 + 1, QLatin1Char(' '))};
    int index = 0;
    for (const auto& value : values) {
        const auto file = directory.filePath(QStringLiteral("malformed-%1.ini").arg(index++));
        store(file, value);
        const QVariant before = stored(file);
        ApplicationSplitDraft draft(file);
        expect(draft.invalidStoredDraft() && draft.mode() == "exclude" && draft.entries().isEmpty() &&
            !draft.routingAvailable(), "malformed stored draft was partially admitted");
        int changes = 0;
        QObject::connect(&draft, &ApplicationSplitDraft::changed, [&] { ++changes; });
        if (draft.editable()) {
            expect(draft.setMode("include") == "corrupt" && draft.addExecutable("C:\\app.exe") == "corrupt" &&
                draft.removeEntry(0) == "corrupt" && changes == 0, "editing overwrote a malformed or future draft");
        }
        expect(stored(file) == before, "reading or rejected editing rewrote the original stored blob");
        if (draft.editable()) {
            expect(draft.clear().isEmpty() && !draft.invalidStoredDraft() && changes == 1,
                "explicit clear could not recover malformed storage");
            ApplicationSplitDraft reloaded(file);
            expect(!reloaded.invalidStoredDraft() && reloaded.entries().isEmpty() && reloaded.mode() == "exclude",
                "explicit recovery did not persist a valid empty draft");
        }
    }
}

void failedStorageNeverPublishesCandidateStateAndCanRetry()
{
    QTemporaryDir directory;
    expect(directory.isValid(), "isolated storage failure directory is unavailable");
    const auto parent = directory.filePath("storage-parent");
    expect(QDir().mkdir(parent), "could not create storage failure fixture parent");
    const auto file = parent + "/settings.ini";
    ApplicationSplitDraft draft(file);
    if (!draft.editable()) return;
    expect(draft.addExecutable("C:\\original.exe").isEmpty(), "initial storage failure fixture could not be saved");
    QFile original(file);
    expect(original.open(QIODevice::ReadOnly), "could not read isolated original settings");
    const QByteArray originalBytes = original.readAll();
    original.close();
    expect(QFile::remove(file) && QDir().rmdir(parent), "could not replace isolated parent for deterministic failure");
    QFile blocker(parent);
    expect(blocker.open(QIODevice::WriteOnly), "could not create isolated non-directory storage blocker");
    blocker.write("fixture");
    blocker.close();
    int changes = 0;
    QObject::connect(&draft, &ApplicationSplitDraft::changed, [&] { ++changes; });
    expect(draft.setMode("include") == "storage" && draft.addExecutable("C:\\candidate.exe") == "storage" &&
        draft.removeEntry(0) == "storage" && draft.clear() == "storage", "unwritable storage reported a successful edit");
    expect(changes == 0 && draft.mode() == "exclude" && draft.entries() == QStringList{"C:\\original.exe"} &&
        !draft.invalidStoredDraft() && !draft.routingAvailable(), "failed persistence published candidate memory state");
    expect(QFile::remove(parent) && QDir().mkdir(parent), "could not restore isolated settings parent");
    QFile restored(file);
    expect(restored.open(QIODevice::WriteOnly) && restored.write(originalBytes) == originalBytes.size(),
        "could not restore isolated settings bytes");
    restored.close();
    expect(draft.setMode("include").isEmpty() && changes == 1, "storage failure prevented a later successful retry");
    ApplicationSplitDraft reloaded(file);
    expect(!reloaded.invalidStoredDraft() && reloaded.mode() == "include" &&
        reloaded.entries() == QStringList{"C:\\original.exe"}, "failed candidate escaped through a later settings sync");
}

QString choiceText(const QVariant& choice, const char* key)
{
    return choice.toMap().value(QString::fromLatin1(key)).toString();
}

void runningChoicesSkipSystemStoreAndDuplicatesAndSortByName()
{
    const QStringList raw{
        QStringLiteral("C:\\Program Files\\Zeta\\zeta.exe"),
        QStringLiteral("c:/program files/zeta/ZETA.EXE"),
        QStringLiteral("C:\\Windows\\explorer.exe"),
        QStringLiteral("C:\\WINDOWS\\System32\\svchost.exe"),
        QStringLiteral("C:\\WindowsTools\\keep.exe"),
        QStringLiteral("C:\\Program Files\\WindowsApps\\Package_1.0_x64\\store.exe"),
        QStringLiteral("D:\\Games\\alpha.exe"),
        QStringLiteral("C:\\Tools\\script.cmd"),
        QStringLiteral("\\\\server\\share\\remote.exe"),
        QString(),
    };
    const auto choices = ApplicationSplitDraft::runningApplicationChoices(raw, QStringLiteral("C:/Windows"));
    expect(choices.size() == 3, "running choices kept system, Store, duplicate or invalid programs");
    expect(choiceText(choices[0], "name") == QStringLiteral("alpha.exe") &&
        choiceText(choices[0], "path") == QStringLiteral("D:\\Games\\alpha.exe") &&
        choiceText(choices[1], "name") == QStringLiteral("keep.exe") &&
        choiceText(choices[1], "path") == QStringLiteral("C:\\WindowsTools\\keep.exe") &&
        choiceText(choices[2], "name") == QStringLiteral("zeta.exe") &&
        choiceText(choices[2], "path") == QStringLiteral("C:\\Program Files\\Zeta\\zeta.exe"),
        "running choices are not sorted by name with the first spelling kept");
    expect(ApplicationSplitDraft::runningApplicationChoices({}, QStringLiteral("C:\\Windows")).isEmpty(),
        "an empty process list produced choices");
}

void chosenFilesUseTheTypedPathChecks()
{
    QTemporaryDir directory;
    ApplicationSplitDraft draft(fixtureFile(directory));
    if (!draft.editable()) {
        expect(draft.addExecutableFile(QUrl::fromLocalFile(QStringLiteral("C:/Apps/app.exe"))) == "unavailable",
            "unsupported platform accepted a chosen file");
        return;
    }
    expect(draft.addExecutableFile(QUrl::fromLocalFile(QStringLiteral("C:/Apps/Browser/browser.exe"))).isEmpty() &&
        draft.entries() == QStringList{QStringLiteral("C:\\Apps\\Browser\\browser.exe")},
        "a chosen local program was not stored as a native path");
    expect(draft.addExecutableFile(QUrl::fromLocalFile(QStringLiteral("c:/apps/browser/BROWSER.EXE"))) == "duplicate",
        "a chosen duplicate program was accepted");
    expect(draft.addExecutableFile(QUrl(QStringLiteral("https://example.com/app.exe"))) == "invalid" &&
        draft.addExecutableFile(QUrl()) == "invalid" &&
        draft.addExecutableFile(QUrl::fromLocalFile(QStringLiteral("C:/Apps/readme.txt"))) == "invalid" &&
        draft.addExecutableFile(QUrl::fromLocalFile(QStringLiteral("//server/share/app.exe"))) == "invalid" &&
        draft.entries().size() == 1, "a remote, non-local or non-program choice was accepted");
#ifdef _WIN32
    QTemporaryDir programs;
    expect(programs.isValid() && QDir(programs.path()).mkpath(QStringLiteral("Long Program Folder")),
        "could not create the long-name program fixture");
    const QString program = programs.filePath(QStringLiteral("Long Program Folder/LongProgramName.exe"));
    QFile file(program);
    expect(file.open(QIODevice::WriteOnly) && file.write("MZ") == 2, "could not create the program fixture");
    file.close();
    const std::wstring wide = QDir::toNativeSeparators(program).toStdWString();
    std::array<wchar_t, 2048> shortBuffer{};
    std::array<wchar_t, 2048> longBuffer{};
    const DWORD shortLength = GetShortPathNameW(wide.c_str(), shortBuffer.data(), static_cast<DWORD>(shortBuffer.size()));
    const DWORD longLength = GetLongPathNameW(wide.c_str(), longBuffer.data(), static_cast<DWORD>(longBuffer.size()));
    expect(longLength > 0 && longLength < longBuffer.size(), "could not read the fixture long path");
    const QString longPath = QString::fromWCharArray(longBuffer.data(), static_cast<qsizetype>(longLength));
    // Volumes without 8.3 names return the long path; then this checks the plain pick.
    const QString picked = shortLength > 0 && shortLength < shortBuffer.size()
        ? QString::fromWCharArray(shortBuffer.data(), static_cast<qsizetype>(shortLength)) : longPath;
    expect(draft.addExecutableFile(QUrl::fromLocalFile(picked)).isEmpty() &&
        draft.entries().size() == 2 && draft.entries().back().compare(longPath, Qt::CaseInsensitive) == 0 &&
        !draft.entries().back().contains(QLatin1Char('~')),
        "a chosen short-name path was not stored in long-name form");
#endif
}

void runningProgramsIncludeAnotherProcessOfThisSession()
{
    QTemporaryDir directory;
    ApplicationSplitDraft draft(fixtureFile(directory));
#ifndef _WIN32
    expect(draft.runningApplications().isEmpty(), "unsupported platform listed running programs");
#else
    const QString self = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
    QProcess child;
    child.start(QCoreApplication::applicationFilePath(), {QStringLiteral("--idle-child")});
    expect(child.waitForStarted(10000), "could not start the idle child process");
    const auto stopChild = qScopeGuard([&child] { child.kill(); child.waitForFinished(5000); });
    bool found = false;
    QVariantList choices;
    QElapsedTimer timer;
    timer.start();
    while (!found && timer.elapsed() < 5000) {
        choices = draft.runningApplications();
        for (const auto& choice : choices) {
            const QString path = choiceText(choice, "path");
            if (path.endsWith(QStringLiteral("\\") + QFileInfo(self).fileName(), Qt::CaseInsensitive)) found = true;
        }
        if (!found) QThread::msleep(100);
    }
    expect(found, "a running program of this session was not listed");
    for (const auto& choice : choices) {
        const QString name = choiceText(choice, "name");
        const QString path = choiceText(choice, "path");
        expect(!name.isEmpty() && path.endsWith(QLatin1Char('\\') + name) &&
            path.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive) && path.size() > 3 && path[1] == QLatin1Char(':'),
            "a running choice is not a full local program path");
        expect(!path.contains(QStringLiteral("\\WindowsApps\\"), Qt::CaseInsensitive),
            "a Store program was offered");
    }
#endif
}

} // namespace

int main(int argc, char** argv)
{
    // The running-program test lists this executable through a second, idle copy.
    if (argc > 1 && std::string_view(argv[1]) == "--idle-child") {
        std::this_thread::sleep_for(std::chrono::seconds(15));
        return 0;
    }
    QCoreApplication application(argc, argv);
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"new draft is inactive and read-only until explicit editing", newDraftNeverClaimsRoutingAndDoesNotWriteOnRead},
        {"ordinary paths normalize and persist without routing", pathsNormalizePersistAndRemainInactive},
        {"per-app unavailable warning and Squirrel refresh", reportsUnavailableExecutablePerAppAndRecognizesASquirrelUpdate},
        {"unsafe path syntax is rejected without persistence", unsafeAndAmbiguousPathFormsAreRejectedWithoutWriting},
        {"modes removal and clear preserve site preferences", strictModesRemovalAndClearPreserveSiteSettings},
        {"entry count and path length bounds", countAndPathLengthBoundsAreEnforced},
        {"malformed and unknown drafts remain untouched until clear", malformedAndUnknownStorageIsPreservedUntilClear},
        {"storage errors preserve memory and support retry", failedStorageNeverPublishesCandidateStateAndCanRetry},
        {"running choices skip system, Store and duplicates", runningChoicesSkipSystemStoreAndDuplicatesAndSortByName},
        {"chosen files use the typed path checks", chosenFilesUseTheTypedPathChecks},
        {"running programs include another process of this session", runningProgramsIncludeAnotherProcessOfThisSession},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        QElapsedTimer timer;
        timer.start();
        try { test(); ++passed; std::cout << "[PASS] " << name << " (" << timer.elapsed() << " ms)" << std::endl; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
