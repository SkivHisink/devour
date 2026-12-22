#include "app/SignInIntegration.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QMetaType>
#include <QStringView>
#include <QTemporaryFile>

#include <string>

#if defined(Q_OS_WIN)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shlobj.h>
#elif defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace devour::app {
namespace {

using Entry = WindowsSignInRegistry::Entry;

QString normalizedPath(const QString& path)
{
    return QDir::cleanPath(QDir::fromNativeSeparators(path));
}

QString windowsAbsolutePath(QString path)
{
    path.replace(QLatin1Char('\\'), QLatin1Char('/'));
    const auto drive = path.isEmpty() ? QChar{} : path.front().toUpper();
    if (path.size() < 3 || drive < u'A' || drive > u'Z' || path[1] != u':' || path[2] != u'/')
        return {};
    return QDir::cleanPath(path);
}

QString commandExecutable(QStringView command)
{
    command = command.trimmed();
    if (command.startsWith(u'"')) {
        const auto close = command.indexOf(u'"', 1);
        if (close < 2 || (close + 1 < command.size() && !command[close + 1].isSpace())) return {};
        return command.mid(1, close - 1).toString();
    }

    qsizetype end = 0;
    while (end < command.size() && !command[end].isSpace()) ++end;
    return command.first(end).toString();
}

QString windowsSignInExecutable(const QVariant& run)
{
    if (run.metaType().id() != QMetaType::QString) return {};
    const auto path = windowsAbsolutePath(commandExecutable(run.toString()));
    return QFileInfo(path).fileName().compare(QStringLiteral("Devour.exe"), Qt::CaseInsensitive) == 0
        ? path : QString{};
}

bool windowsExecutableIsMissing(const QString& path)
{
#if defined(Q_OS_WIN)
    const auto native = QDir::toNativeSeparators(path).toStdWString();
    if (GetFileAttributesW(native.c_str()) != INVALID_FILE_ATTRIBUTES) return false;
    const auto error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
#else
    return !QFileInfo::exists(path);
#endif
}

QString longWindowsPath(const QString& path)
{
#if defined(Q_OS_WIN)
    const auto native = QDir::toNativeSeparators(path).toStdWString();
    const auto necessary = GetLongPathNameW(native.c_str(), nullptr, 0);
    if (necessary != 0) {
        std::wstring expanded(necessary, L'\0');
        const auto length = GetLongPathNameW(native.c_str(), expanded.data(), necessary);
        if (length != 0 && length < necessary) return QString::fromWCharArray(expanded.data(), length);
    }
#endif
    return path;
}

bool approvedBlocked(const QVariant& value)
{
    if (value.metaType().id() != QMetaType::QByteArray) return false;
    const auto bytes = value.toByteArray();
    return !bytes.isEmpty() && (bytes.front() & 1);
}

#if defined(Q_OS_WIN)
const wchar_t* registryPath(const Entry entry)
{
    return entry == Entry::Run
        ? L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        : L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
}

std::optional<QVariant> readRegistry(const Entry entry)
{
    DWORD type = 0;
    DWORD size = 0;
    auto status = RegGetValueW(HKEY_CURRENT_USER, registryPath(entry), L"Devour",
        RRF_RT_ANY | RRF_NOEXPAND, &type, nullptr, &size);
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return QVariant{};
    if (status != ERROR_SUCCESS || size > 65536) return std::nullopt;
    QByteArray bytes(static_cast<qsizetype>(size), '\0');
    status = RegGetValueW(HKEY_CURRENT_USER, registryPath(entry), L"Devour",
        RRF_RT_ANY | RRF_NOEXPAND, &type, bytes.data(), &size);
    if (status != ERROR_SUCCESS) return std::nullopt;
    if (type == REG_BINARY) return QVariant(bytes.first(size));
    if (type == REG_SZ && size >= sizeof(wchar_t) && size % sizeof(wchar_t) == 0) {
        return QVariant(QString::fromWCharArray(reinterpret_cast<const wchar_t*>(bytes.constData()),
            size / sizeof(wchar_t) - 1));
    }
    // Preserve presence for unexpected types so a removal still checks absence.
    return QVariant(false);
}

bool writeRegistry(const Entry entry, const QVariant& value)
{
    HKEY key = nullptr;
    auto status = value.isValid()
        ? RegCreateKeyExW(HKEY_CURRENT_USER, registryPath(entry), 0, nullptr, 0,
            KEY_SET_VALUE, nullptr, &key, nullptr)
        : RegOpenKeyExW(HKEY_CURRENT_USER, registryPath(entry), 0, KEY_SET_VALUE, &key);
    if (!value.isValid() && (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND)) return true;
    if (status != ERROR_SUCCESS) return false;
    if (value.isValid()) {
        const auto text = value.toString().toStdWString();
        status = RegSetValueExW(key, L"Devour", 0, REG_SZ,
            reinterpret_cast<const BYTE*>(text.c_str()),
            static_cast<DWORD>((text.size() + 1) * sizeof(wchar_t)));
    } else {
        status = RegDeleteValueW(key, L"Devour");
        if (status == ERROR_FILE_NOT_FOUND) status = ERROR_SUCCESS;
    }
    RegCloseKey(key);
    return status == ERROR_SUCCESS;
}
#endif

#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
// Read just the Desktop Entry group. Localized keys and other groups remain
// intact when generating the autostart entry from the installed launcher.
QByteArray entryValue(const QByteArray& contents, const QByteArray& key)
{
    bool entry = false;
    for (const auto& line : contents.split('\n')) {
        const auto trimmed = line.trimmed();
        if (trimmed.startsWith('[')) entry = trimmed == "[Desktop Entry]";
        else if (entry && trimmed.startsWith(key + '=')) return trimmed.mid(key.size() + 1).trimmed();
    }
    return {};
}

QByteArray desktopContents(const QString& file, const bool followLink = false)
{
    const int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | (followLink ? 0 : O_NOFOLLOW);
    const int fd = ::open(QFile::encodeName(file).constData(), flags);
    if (fd < 0) return {};
    struct stat status{};
    QFile source;
    if (::fstat(fd, &status) != 0 || !S_ISREG(status.st_mode) || status.st_size > 65536 ||
        !source.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return {};
    }
    return source.read(65536);
}

constexpr auto DesktopExec = "/usr/bin/Devour --at-sign-in";

bool canReconcileDesktopEntry(const QString& path, const QByteArray& generated)
{
    const auto nativePath = QFile::encodeName(path);
    struct stat status{};
    if (::lstat(nativePath.constData(), &status) != 0) return errno == ENOENT;
    if (!S_ISREG(status.st_mode) || generated.isEmpty()) return false;

    const auto current = desktopContents(path);
    const auto exec = entryValue(current, "Exec");
    if (exec == DesktopExec) return false;
    const auto executable = commandExecutable(QString::fromUtf8(exec));
    if (!QDir::isAbsolutePath(executable) || QFileInfo(executable).fileName() != QStringLiteral("Devour") ||
        exec != executable.toUtf8() + " --at-sign-in") return false;

    // A prior generated entry differs only in the unquoted Devour executable.
    auto expected = generated;
    expected.replace(QByteArray("\nExec=") + DesktopExec + '\n', "\nExec=" + exec + '\n');
    if (expected != current) return false;
    const auto nativeExecutable = QFile::encodeName(executable);
    return ::stat(nativeExecutable.constData(), &status) != 0 && errno == ENOENT;
}

QString autostartPath()
{
    auto config = qEnvironmentVariable("XDG_CONFIG_HOME");
    if (!QDir::isAbsolutePath(config)) config = QDir::homePath() + QStringLiteral("/.config");
    return QDir(config).filePath(QStringLiteral("autostart/app.devour.client.desktop"));
}
#endif

} // namespace

bool isCanonicalMsiExecutable(const QString& executable, const QString& programFiles)
{
    const auto root = windowsAbsolutePath(programFiles);
    const auto process = windowsAbsolutePath(executable);
    if (root.isEmpty() || process.isEmpty()) return false;
    return normalizedPath(longWindowsPath(process)).compare(
        QDir(normalizedPath(longWindowsPath(root))).filePath(QStringLiteral("Devour/bin/Devour.exe")),
        Qt::CaseInsensitive) == 0;
}

bool isCanonicalMsiInstall()
{
#if defined(Q_OS_WIN)
    wchar_t programFiles[MAX_PATH]{};
    return SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_PROGRAM_FILES, nullptr, SHGFP_TYPE_CURRENT, programFiles)) &&
        isCanonicalMsiExecutable(QCoreApplication::applicationFilePath(), QString::fromWCharArray(programFiles));
#else
    return false;
#endif
}

SignInIntegration windowsSignInIntegration(WindowsSignInRegistry registry, const QString& executable, const bool canonical)
{
    const auto command = QStringLiteral("\"%1\" --at-sign-in").arg(QDir::toNativeSeparators(normalizedPath(executable)));
    const auto matches = [command](const QVariant& value) {
        return value.metaType().id() == QMetaType::QString && value.toString() == command;
    };
    return {
        canonical,
        [registry, matches] {
            const auto run = registry.read(Entry::Run);
            const auto approved = registry.read(Entry::StartupApproved);
            return SignInState{
                run && (matches(*run) || QFileInfo(windowsSignInExecutable(*run)).isFile()),
                approved && approvedBlocked(*approved),
            };
        },
        [registry, command, matches](const bool enabled, const bool explicitChoice) {
            if (enabled && !explicitChoice) {
                const auto existing = registry.read(Entry::Run);
                if (!existing) return false;
                if (existing->isValid()) {
                    const auto path = windowsSignInExecutable(*existing);
                    if (matches(*existing) || path.isEmpty() || !windowsExecutableIsMissing(path)) return true;
                }
            }
            if (!registry.write(Entry::Run, enabled ? QVariant(command) : QVariant{})) return false;
            const auto run = registry.read(Entry::Run);
            if (!run || (enabled ? !matches(*run) : run->isValid())) return false;
            if (!enabled || !explicitChoice) return true;
            const auto previous = registry.read(Entry::StartupApproved);
            if (!previous) return false;
            if (!previous->isValid()) return true;
            if (!registry.write(Entry::StartupApproved, {})) return false;
            const auto approved = registry.read(Entry::StartupApproved);
            return approved && !approved->isValid();
        },
    };
}

SignInIntegration xdgSignInIntegration(const QString& launcher)
{
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    const auto path = autostartPath();
    const auto read = [path] {
        const auto contents = desktopContents(path, true);
        const auto executable = commandExecutable(QString::fromUtf8(entryValue(contents, "Exec")));
        return SignInState{
            QFileInfo(executable).fileName() == QStringLiteral("Devour"),
            entryValue(contents, "Hidden").toLower() == "true" ||
                entryValue(contents, "X-GNOME-Autostart-enabled").toLower() == "false",
        };
    };
    return {
        true,
        read,
        [path, launcher, read](const bool enabled, const bool explicitChoice) {
            const QFileInfo target(path);
            if (target.isSymLink()) return !explicitChoice;
            if (!enabled) return (!target.exists() || QFile::remove(path)) && !QFileInfo::exists(path);
            auto contents = desktopContents(launcher);
            if (entryValue(contents, "Exec") == "Devour") {
                contents.replace("\r\n", "\n");
                contents.replace("\nExec=Devour\n",
                    QByteArray("\nExec=") + DesktopExec + "\nX-GNOME-Autostart-enabled=true\n");
            } else {
                contents.clear();
            }
            if (!explicitChoice && !canReconcileDesktopEntry(path, contents)) return true;
            if (contents.isEmpty() || !QDir().mkpath(target.absolutePath())) return false;
            QTemporaryFile file(target.absolutePath() + QStringLiteral("/.devour-autostart-XXXXXX"));
            if (!file.open() ||
                !file.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther) ||
                file.write(contents) != contents.size() || !file.flush()) return false;
            file.close();
            if (!explicitChoice && !canReconcileDesktopEntry(path, contents)) return true;
            if (QFileInfo(path).isSymLink()) return false;
            // POSIX rename replaces a directory entry without resolving a
            // destination symlink, including one created after the check.
            if (::rename(QFile::encodeName(file.fileName()).constData(),
                    QFile::encodeName(path).constData()) != 0) return false;
            const auto state = read();
            return state.registered && !state.blocked;
        },
    };
#else
    Q_UNUSED(launcher);
    return {};
#endif
}

SignInIntegration nativeSignInIntegration()
{
#if defined(Q_OS_WIN)
    return windowsSignInIntegration({readRegistry, writeRegistry},
        QCoreApplication::applicationFilePath(), isCanonicalMsiInstall());
#elif defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    if (normalizedPath(QCoreApplication::applicationFilePath()) == QStringLiteral("/usr/bin/Devour"))
        return xdgSignInIntegration(QStringLiteral("/usr/share/applications/app.devour.client.desktop"));
#endif
    return {};
}

} // namespace devour::app
