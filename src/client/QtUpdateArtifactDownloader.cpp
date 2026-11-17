#include "client/QtUpdateArtifactDownloader.h"
#include "client/QtTunnelBoundProxy.h"
#include <QCryptographicHash>
#include <QDir>
#include <QEventLoop>
#include <QFileInfo>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QStorageInfo>
#include <QTemporaryFile>
#include <QTimer>
#include <QUrl>

namespace devour::client {
namespace {
bool validTarget(const UpdateDownloadTarget& t) {
    return t.expectedSize > 0 && t.expectedSize <= MaxUpdateArtifactBytes &&
        isCanonicalUpdateSha256(t.expectedSha256) && validateUpdateDownloadUrl(t.url) == UpdateDownloadPlanError::None;
}
UpdateDownloadPlanError finishHash(const UpdateDownloadTarget& target, quint64 size, QCryptographicHash& hash) {
    return validateCompletedUpdateDownload(target, size, hash.result().toHex().toStdString());
}
}
UpdateDownloadPlanError copyAndVerifyUpdateStream(QIODevice& source, QIODevice& destination,
    const UpdateDownloadTarget& target, std::stop_token stop, std::function<void(quint64)> progress) {
    if (!validTarget(target) || !source.isReadable() || !destination.isWritable()) return UpdateDownloadPlanError::InvalidRequest;
    QCryptographicHash hash(QCryptographicHash::Sha256); quint64 size = 0;
    while (!source.atEnd()) {
        if (stop.stop_requested()) return UpdateDownloadPlanError::Cancelled;
        const auto bytes = source.read(65536);
        if (bytes.isEmpty()) return UpdateDownloadPlanError::SizeMismatch;
        if (static_cast<quint64>(bytes.size()) > target.expectedSize - size) return UpdateDownloadPlanError::SizeMismatch;
        if (destination.write(bytes) != bytes.size()) return UpdateDownloadPlanError::InvalidRequest;
        hash.addData(bytes); size += static_cast<quint64>(bytes.size()); if (progress) progress(size);
    }
    if (stop.stop_requested()) return UpdateDownloadPlanError::Cancelled;
    return finishHash(target, size, hash);
}
QtUpdateArtifactDownloadResult downloadQtUpdateArtifact(const UpdateDownloadPlan& plan,
    QtUpdateDownloadRoute route, const QString& cacheDirectory, std::stop_token stop,
    std::function<void(quint64)> progress) {
    // Initialize a fresh worker's dispatcher before proxy timers and sockets.
    QEventLoop loop;
    if (plan.mirrors.empty() || plan.mirrors.size() > 8 || plan.maximumRedirects > 3 ||
        (route.required && (!route.captured || !agent::isValidLocalAgentTunnelRoute(*route.captured))) ||
        (!route.required && (!route.directConsent || route.captured)) || cacheDirectory.isEmpty()) return {};
    const auto& identity = plan.mirrors.front();
    for (const auto& target : plan.mirrors) {
        if (!validTarget(target) || target.expectedSize != identity.expectedSize ||
            target.expectedSha256 != identity.expectedSha256) return {};
    }
    // Only an explicit user-cache destination is accepted; no installer path.
    const QFileInfo directoryInfo(cacheDirectory);
    if (!directoryInfo.isAbsolute() || directoryInfo.isSymLink() || !directoryInfo.isDir()) return {};
    const auto canonicalDirectory = directoryInfo.canonicalFilePath();
    const QStorageInfo storage(canonicalDirectory);
    if (!storage.isValid() || storage.isReadOnly() || storage.bytesAvailable() <
        static_cast<qint64>(identity.expectedSize + 32ULL * 1024 * 1024)) return {};
    UpdateDownloadPlanError last = UpdateDownloadPlanError::InvalidRequest;
    for (const auto& initial : plan.mirrors) {
        std::string current = initial.url; std::uint32_t redirects = 0;
        for (;;) {
            if (stop.stop_requested()) return {.error = UpdateDownloadPlanError::Cancelled};
            QTemporaryFile file(QDir(canonicalDirectory).filePath(QStringLiteral("devour-update-XXXXXX.part")));
            if (!file.open()) return {};
            file.setAutoRemove(true);
            const QUrl url(QString::fromStdString(current), QUrl::StrictMode);
            if (!url.isValid()) { last = UpdateDownloadPlanError::UnsafeUrl; break; }
            QtTunnelBoundProxy proxy(route.captured, url, [](const QHostAddress& address) {
                return validateUpdateResolvedAddress(address.toString().toStdString()) == UpdateDownloadPlanError::None;
            });
            if (!proxy.ready()) { last = UpdateDownloadPlanError::UnsafeResolvedAddress; break; }
            QNetworkAccessManager manager; manager.setProxy(proxy.proxy()); manager.setCookieJar(nullptr);
            manager.setRedirectPolicy(QNetworkRequest::ManualRedirectPolicy);
            QNetworkRequest request(url);
            request.setTransferTimeout(30000);
            request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
            request.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
            request.setAttribute(QNetworkRequest::CacheSaveControlAttribute, false);
            request.setRawHeader("Accept-Encoding", "identity"); request.setRawHeader("Connection", "close");
            QNetworkReply* reply = manager.get(request);
            // Qt6.11 SOCKS requires a response-cap-sized buffer; each readyRead
            // still drains bounded chunks to disk rather than retaining the MSI.
            reply->setReadBufferSize(static_cast<qint64>(identity.expectedSize + 16384));
            QTimer cancellation, deadline;
            cancellation.setInterval(100); deadline.setSingleShot(true); deadline.setInterval(15 * 60 * 1000);
            QCryptographicHash hash(QCryptographicHash::Sha256); quint64 size = 0;
            bool failed = false, headersChecked = false, redirected = false;
            auto drain = [&] {
                if (failed || redirected) return;
                const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                if (status == 0) return;
                if (status >= 300 && status <= 399) { redirected = true; reply->abort(); return; }
                if (!headersChecked) {
                    bool lengthOk = false;
                    const auto length = reply->rawHeader("Content-Length").toULongLong(&lengthOk);
                    const auto encoding = reply->rawHeader("Content-Encoding").trimmed().toLower();
                    if (status != 200 || !lengthOk || length != identity.expectedSize ||
                        reply->hasRawHeader("Transfer-Encoding") || (!encoding.isEmpty() && encoding != "identity")) {
                        failed = true; reply->abort(); return;
                    }
                    headersChecked = true;
                }
                while (reply->bytesAvailable() > 0) {
                    const auto bytes = reply->read(65536);
                    if (bytes.isEmpty() || static_cast<quint64>(bytes.size()) > identity.expectedSize - size ||
                        file.write(bytes) != bytes.size()) { failed = true; reply->abort(); return; }
                    hash.addData(bytes); size += static_cast<quint64>(bytes.size()); if (progress) progress(size);
                }
            };
            QObject::connect(reply, &QNetworkReply::readyRead, &loop, drain);
            QObject::connect(reply, &QNetworkReply::finished, &loop, [&] { drain(); loop.quit(); });
            QObject::connect(&cancellation, &QTimer::timeout, &loop, [&] { if (stop.stop_requested()) { failed = true; reply->abort(); } });
            QObject::connect(&deadline, &QTimer::timeout, &loop, [&] { failed = true; reply->abort(); });
            // A cached/failed reply may finish before signal connections are
            // installed. Queue the same completion path before entering the
            // loop instead of waiting until the deadline in that case.
            if (reply->isFinished()) QTimer::singleShot(0, &loop, [&] { drain(); loop.quit(); });
            cancellation.start(); deadline.start(); loop.exec(); cancellation.stop(); deadline.stop();
            if (stop.stop_requested()) return {.error = UpdateDownloadPlanError::Cancelled};
            if (redirected && !failed) {
                const auto next = url.resolved(reply->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl()).toString(QUrl::FullyEncoded).toStdString();
                const auto decision = validateUpdateRedirect(plan, current, next, redirects);
                if (!decision.accepted()) { last = decision.error; break; }
                current = next; redirects = decision.redirectCount; continue;
            }
            if (failed || !headersChecked || reply->error() != QNetworkReply::NoError || !file.flush()) {
                last = UpdateDownloadPlanError::SizeMismatch; break;
            }
            last = finishHash(identity, size, hash);
            if (last != UpdateDownloadPlanError::None) break;
            file.close(); file.setAutoRemove(false);
            return {.path = file.fileName(), .error = UpdateDownloadPlanError::None};
        }
    }
    return {.error = last};
}
} // namespace devour::client
