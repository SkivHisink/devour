#pragma once

#include <QByteArray>
#include <QString>
#include <QUrl>

#include <functional>
#include <memory>
#include <optional>
#include <stop_token>

class QNetworkAccessManager;
class QIODevice;

namespace devour::app {

enum class GitHubAssetKind { None, WindowsMsi, LinuxDeb, AndroidApk };

struct GitHubReleaseAsset {
    QString name;
    QUrl url;
    qint64 size;
    QByteArray sha256;
};

[[nodiscard]] QString githubAssetName(GitHubAssetKind kind, const QString& version);
[[nodiscard]] std::optional<GitHubReleaseAsset> validateGitHubAsset(
    GitHubAssetKind kind, const QString& version, const QString& name, const QString& url,
    qint64 size, const QString& digest);
[[nodiscard]] bool allowGitHubAssetRedirect(const QUrl& target, unsigned redirects);
[[nodiscard]] bool verifyGitHubAsset(QIODevice& file, const GitHubReleaseAsset& asset, std::stop_token stop);

enum class GitHubMsiStatus { Idle, Downloading, Checking, Confirming, DownloadFailed, InvalidFile, Cancelled, LaunchFailed };
using GitHubMsiProgress = std::function<void(GitHubMsiStatus, int)>;
// Runs only the CLI creation under the GUI's Quit and resume-intent gate.
using GitHubMsiHandoff = std::function<bool(const std::function<bool()>&)>;
using GitHubMsiInstall = std::function<bool(const QString&, const GitHubReleaseAsset&,
    std::stop_token, GitHubMsiProgress, GitHubMsiHandoff)>;

[[nodiscard]] QString downloadGitHubMsi(const QString& directory,
    const GitHubReleaseAsset& asset, std::stop_token stop, const GitHubMsiProgress& progress,
    const std::function<std::unique_ptr<QNetworkAccessManager>()>& makeManager = {});
#ifdef _WIN32
[[nodiscard]] bool installGitHubMsi(const QString& directory, const GitHubReleaseAsset& asset,
    std::stop_token stop, const GitHubMsiProgress& progress, const GitHubMsiHandoff& handoff,
    const QString& userSid);
#endif

} // namespace devour::app
