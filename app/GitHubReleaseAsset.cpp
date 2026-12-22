#include "app/GitHubReleaseAsset.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QTimer>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "packaging/windows/DesktopUpdateHandoff.h"
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#endif

namespace devour::app {
namespace {

constexpr qint64 MaxAssetBytes = 512LL * 1024 * 1024;
constexpr qint64 ChunkBytes = 64 * 1024;

QString releaseUrl(const QString& version, const QString& name)
{
    return QStringLiteral("https://github.com/SkivHisink/devour/releases/download/v%1/%2").arg(version, name);
}

} // namespace

QString githubAssetName(const GitHubAssetKind kind, const QString& version)
{
    switch (kind) {
    case GitHubAssetKind::WindowsMsi: return QStringLiteral("Devour-%1-Windows-AMD64.msi").arg(version);
    case GitHubAssetKind::LinuxDeb: return QStringLiteral("devour_%1-1_amd64.deb").arg(version);
    case GitHubAssetKind::AndroidApk: return QStringLiteral("Devour-%1-Android-arm64.apk").arg(version);
    case GitHubAssetKind::None: return {};
    }
    return {};
}

std::optional<GitHubReleaseAsset> validateGitHubAsset(const GitHubAssetKind kind,
    const QString& version, const QString& name, const QString& url, const qint64 size, const QString& digest)
{
    static const QRegularExpression hash(QStringLiteral("\\Asha256:[0-9a-fA-F]{64}\\z"));
    if (name.isEmpty() || name != githubAssetName(kind, version) || url != releaseUrl(version, name) ||
        size <= 0 || size > MaxAssetBytes || !hash.match(digest).hasMatch()) return std::nullopt;
    return GitHubReleaseAsset{name, QUrl(url, QUrl::StrictMode), size, QByteArray::fromHex(digest.mid(7).toLatin1())};
}

bool allowGitHubAssetRedirect(const QUrl& target, const unsigned redirects)
{
    if (redirects >= 5 || !target.isValid() || target.scheme() != QStringLiteral("https") ||
        target.authority().contains(QLatin1Char('@')) || target.hasFragment() || target.port(443) != 443) return false;
    const auto host = target.host();
    return host == QStringLiteral("github.com") || host == QStringLiteral("objects.githubusercontent.com") ||
        host == QStringLiteral("release-assets.githubusercontent.com");
}

bool verifyGitHubAsset(QIODevice& file, const GitHubReleaseAsset& asset, const std::stop_token stop)
{
    if (file.size() != asset.size) return false;
    QCryptographicHash hash(QCryptographicHash::Sha256);
    qint64 remaining = asset.size;
    while (remaining > 0) {
        if (stop.stop_requested()) return false;
        const auto bytes = file.read(qMin(remaining, ChunkBytes));
        if (bytes.isEmpty()) return false;
        hash.addData(bytes);
        remaining -= bytes.size();
    }
    return !stop.stop_requested() && file.atEnd() && hash.result() == asset.sha256;
}

QString downloadGitHubMsi(const QString& directory, const GitHubReleaseAsset& asset,
    const std::stop_token stop, const GitHubMsiProgress& progress,
    const std::function<std::unique_ptr<QNetworkAccessManager>()>& makeManager)
{
    // Use a dedicated update directory and serialize callers across processes.
    static const QRegularExpression msiName(QStringLiteral("\\ADevour-([0-9]+\\.[0-9]+\\.[0-9]+)-Windows-AMD64\\.msi\\z"));
    const auto match = msiName.match(asset.name);
    if (!match.hasMatch() || asset.url.toString() != releaseUrl(match.captured(1), asset.name) ||
        asset.size <= 0 || asset.size > MaxAssetBytes || asset.sha256.size() != 32 || !progress) return {};
    const QDir cache(directory);
    const QFileInfo info(directory);
    const QFileInfo parentInfo(info.absolutePath());
    if (!info.isAbsolute() || info.isSymLink() || info.isJunction() || parentInfo.isSymLink() ||
        parentInfo.isJunction() || !QDir().mkpath(directory)) return {};
    QLockFile lock(cache.filePath(QStringLiteral(".download.lock")));
    if (!lock.tryLock(0)) return {};
    const auto path = cache.filePath(asset.name);
    const auto partial = path + QStringLiteral(".part");
    // Match only the files this downloader creates, including abandoned partials.
    const QRegularExpression owned(QStringLiteral("\\ADevour-[0-9]+\\.[0-9]+\\.[0-9]+-Windows-AMD64\\.msi(?:\\.part)?\\z"));
    for (const auto& entry : cache.entryList(QDir::Files | QDir::Hidden | QDir::System)) {
        const auto stale = cache.filePath(entry);
        if (owned.match(entry).hasMatch() && stale != path && !QFile::remove(stale)) return {};
    }

    QFile file(partial);
    if (!file.open(QIODevice::WriteOnly | QIODevice::NewOnly)) return {};
    const auto cleanup = qScopeGuard([&] { file.close(); QFile::remove(partial); });
    QEventLoop loop;
    auto manager = makeManager ? makeManager() : std::make_unique<QNetworkAccessManager>();
    manager->setRedirectPolicy(QNetworkRequest::ManualRedirectPolicy);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    qint64 received = 0;
    auto current = asset.url;
    for (unsigned redirects = 0; !stop.stop_requested(); ++redirects) {
        QNetworkRequest request(current);
        request.setTransferTimeout(30000);
        request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
        request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
        request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
        request.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
        request.setRawHeader("Accept-Encoding", "identity");
        std::unique_ptr<QNetworkReply> reply(manager->get(request));
        reply->setReadBufferSize(4 * ChunkBytes);
        bool failed = false;
        QUrl redirect;
        QTimer poll;
        QTimer deadline;
        deadline.setSingleShot(true);
        const auto abort = [&] { failed = true; reply->abort(); };
        const auto drain = [&] {
            if (failed || !redirect.isEmpty()) return;
            const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            if (status == 0) return;
            if (status >= 300 && status < 400) {
                const auto target = reply->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl();
                const auto location = target.isEmpty()
                    ? QUrl::fromEncoded(reply->rawHeader("Location"), QUrl::StrictMode) : target;
                const auto next = current.resolved(location);
                if (location.isEmpty() || received != 0 || !allowGitHubAssetRedirect(next, redirects)) {
                    abort();
                } else {
                    redirect = next;
                    if (!reply->isFinished()) reply->abort();
                }
                return;
            }
            if (status != 200) { abort(); return; }
            const auto encoding = reply->rawHeader("Content-Encoding").trimmed().toLower();
            const auto length = reply->header(QNetworkRequest::ContentLengthHeader);
            if ((!encoding.isEmpty() && encoding != "identity") ||
                (length.isValid() && length.toLongLong() != asset.size)) {
                abort(); return;
            }
            while (reply->bytesAvailable() > 0) {
                const auto bytes = reply->read(ChunkBytes);
                if (bytes.isEmpty() || bytes.size() > asset.size - received || file.write(bytes) != bytes.size()) {
                    abort(); return;
                }
                received += bytes.size();
                hash.addData(bytes);
                progress(GitHubMsiStatus::Downloading, static_cast<int>(100 * received / asset.size));
            }
        };
        QObject::connect(reply.get(), &QNetworkReply::metaDataChanged, &loop, drain);
        QObject::connect(reply.get(), &QNetworkReply::readyRead, &loop, drain);
        QObject::connect(reply.get(), &QNetworkReply::finished, &loop, &QEventLoop::quit);
        QObject::connect(&poll, &QTimer::timeout, &loop, [&] { if (stop.stop_requested()) abort(); });
        QObject::connect(&deadline, &QTimer::timeout, &loop, abort);
        poll.start(100);
        deadline.start(15 * 60 * 1000);
        if (!reply->isFinished()) loop.exec();
        drain();
        if (failed || stop.stop_requested()) return {};
        if (!redirect.isEmpty()) {
            current = redirect;
            continue;
        }
        if (reply->error() != QNetworkReply::NoError) return {};
        progress(GitHubMsiStatus::Checking, 100);
        if (reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt() != 200 ||
            received != asset.size || hash.result() != asset.sha256 || !file.flush()) return {};
        file.close();
        // Keep the previous complete file until the new stream has verified.
        if ((QFileInfo::exists(path) || QFileInfo(path).isSymLink()) && !QFile::remove(path)) return {};
        return file.rename(path) ? path : QString{};
    }
    return {};
}

#ifdef _WIN32
namespace {

bool launchInstaller(const std::wstring& launcher, std::wstring command,
    const HANDLE package, PROCESS_INFORMATION& process)
{
    HANDLE pin = nullptr;
    const auto current = GetCurrentProcess();
    if (!DuplicateHandle(current, package, current, &pin, 0, TRUE, DUPLICATE_SAME_ACCESS)) return false;
    const auto closePin = qScopeGuard([&] { CloseHandle(pin); });
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    if (size == 0) return false;
    std::vector<unsigned char> storage(size);
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &size)) return false;
    const auto releaseList = qScopeGuard([&] { DeleteProcThreadAttributeList(startup.lpAttributeList); });
    if (!UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            &pin, sizeof(pin), nullptr, nullptr)) return false;
    command += L" " + std::to_wstring(reinterpret_cast<UINT_PTR>(pin));
    return CreateProcessW(launcher.c_str(), command.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &startup.StartupInfo, &process) != FALSE;
}

std::optional<DWORD> runInstallerLauncher(const std::wstring& msi, const QString& userSid,
    const HANDLE package, const std::stop_token stop, const GitHubMsiHandoff& handoff)
{
    const auto launcher = QDir::toNativeSeparators(QCoreApplication::applicationDirPath() +
        QStringLiteral("/devour-cli.exe")).toStdWString();
    const auto desktop = devour::installer::desktopUpdateProcessIdentity();
    if (desktop.empty()) return std::nullopt;
    auto command = L"\"" + launcher + L"\" --launch-github-msi \"" + msi + L"\" " + userSid.toStdWString() +
        L" " + desktop;
    const HANDLE cancelled = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!cancelled) return std::nullopt;
    const auto closeEvent = qScopeGuard([&] { CloseHandle(cancelled); });
    const std::stop_callback cancelWait(stop, [=] { SetEvent(cancelled); });
    PROCESS_INFORMATION process{};
    if (!handoff([&] { return launchInstaller(launcher, command, package, process); })) return std::nullopt;
    CloseHandle(process.hThread);
    const auto closeProcess = qScopeGuard([&] { CloseHandle(process.hProcess); });
    // The child owns the same no-write package handle while elevation is pending.
    // Explicit Quit can leave the wait without releasing that pin.
    const HANDLE waitingFor[]{cancelled, process.hProcess};
    const auto waited = WaitForMultipleObjects(2, waitingFor, FALSE, INFINITE);
    if (waited == WAIT_OBJECT_0) return ERROR_CANCELLED;
    DWORD result = 0;
    if (waited != WAIT_OBJECT_0 + 1U ||
        !GetExitCodeProcess(process.hProcess, &result)) return std::nullopt;
    return result;
}

} // namespace

bool installGitHubMsi(const QString& directory, const GitHubReleaseAsset& asset,
    const std::stop_token stop, const GitHubMsiProgress& progress, const GitHubMsiHandoff& handoff,
    const QString& userSid)
{
    const auto path = downloadGitHubMsi(directory, asset, stop, progress);
    if (path.isEmpty()) {
        progress(GitHubMsiStatus::DownloadFailed, 0);
        return false;
    }

    // Open without sharing writes or deletes. Keep this identity pinned while
    // checking and handing the file off to Windows Installer.
    const auto nativePath = QDir::toNativeSeparators(path).toStdWString();
    const auto handle = CreateFileW(nativePath.c_str(), GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        progress(GitHubMsiStatus::InvalidFile, 0);
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(handle);
        progress(GitHubMsiStatus::InvalidFile, 0);
        return false;
    }
    const auto fd = _open_osfhandle(reinterpret_cast<intptr_t>(handle), _O_RDONLY | _O_BINARY);
    if (fd < 0) {
        CloseHandle(handle);
        progress(GitHubMsiStatus::InvalidFile, 0);
        return false;
    }
    const auto closeFd = qScopeGuard([&] { _close(fd); });
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly) || !verifyGitHubAsset(file, asset, stop)) {
        progress(GitHubMsiStatus::InvalidFile, 0);
        return false;
    }
    if (stop.stop_requested() || path.contains(QLatin1Char('"'))) {
        progress(GitHubMsiStatus::LaunchFailed, 0);
        return false;
    }
    progress(GitHubMsiStatus::Confirming, 100);
    const auto result = runInstallerLauncher(nativePath, userSid, handle, stop, handoff);
    if (result == ERROR_SUCCESS) return true;
    progress(result == ERROR_CANCELLED ? GitHubMsiStatus::Cancelled : GitHubMsiStatus::LaunchFailed, 0);
    return false;
}
#endif

} // namespace devour::app
