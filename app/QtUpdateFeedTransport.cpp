#include "app/QtUpdateFeedTransport.h"

#include "client/QtTunnelBoundProxy.h"
#include "client/UpdateDownloadPlan.h"
#include "client/UpdateReleaseManifest.h"

#include <QEventLoop>
#include <QHostAddress>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QUrl>
#include <algorithm>
#include <chrono>
#include <set>

namespace devour::app {
namespace {
std::string originOf(const std::string_view text)
{
    const QUrl url(QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size())), QUrl::StrictMode);
    return (QStringLiteral("https://") + url.host().toLower()).toStdString();
}

bool redirectStatus(const int status)
{ return status == 301 || status == 302 || status == 303 || status == 307 || status == 308; }
} // namespace

bool isSafeUpdateFeedUrl(const std::string_view text)
{
    if (client::validateUpdateDownloadUrl(text) != client::UpdateDownloadPlanError::None ||
        !std::ranges::all_of(text, [](const unsigned char c) { return c > 32U && c < 127U && c != '\\'; })) return false;
    const QUrl url(QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size())), QUrl::StrictMode);
    if (!url.isValid() || url.scheme() != QStringLiteral("https") || url.host().isEmpty() ||
        url.port() != -1 || !url.userInfo().isEmpty() || url.hasFragment() ||
        !url.path().startsWith(QLatin1Char('/')) || !QHostAddress(url.host()).isNull()) return false;
    // Qt must not reinterpret the signed authority or silently normalize escapes.
    return url.toString(QUrl::FullyEncoded).toStdString() == text;
}

bool isValidUpdateFeedSource(const client::PolicyUpdateFeed& source)
{
    if (!isSafeUpdateFeedUrl(source.url) || !isSafeUpdateFeedUrl(source.pageUrl) ||
        source.redirectOrigins.size() > 4U) return false;
    std::set<std::string> unique;
    for (const auto& origin : source.redirectOrigins) {
        if (!isSafeUpdateFeedUrl(origin + "/") || originOf(origin + "/") != origin ||
            !unique.insert(origin).second) return false;
    }
    return true;
}

bool isAllowedUpdateFeedRedirect(const client::PolicyUpdateFeed& source,
    const std::string_view target, const unsigned redirectsAlreadyFollowed)
{
    if (redirectsAlreadyFollowed >= 3U || !isValidUpdateFeedSource(source) ||
        !isSafeUpdateFeedUrl(target)) return false;
    const auto origin = originOf(target);
    return origin == originOf(source.url) ||
        std::ranges::find(source.redirectOrigins, origin) != source.redirectOrigins.end();
}

UpdateFeedFetchResult fetchQtUpdateFeed(const client::PolicyUpdateFeed& source, const std::stop_token stop)
{
    // A fresh std::jthread has no dispatcher until its first event loop exists.
    // Establish it before the proxy creates timers and socket notifications.
    QEventLoop loop;
    const auto failure = [] { return UpdateFeedFetchResult{{}, QStringLiteral("network_error")}; };
    if (!isValidUpdateFeedSource(source) || stop.stop_requested()) return failure();
    const auto absoluteDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    std::string current = source.url;
    unsigned redirects = 0;
    std::size_t remainingBytes = client::MaxUpdateReleaseManifestBytes;
    for (;;) {
        if (stop.stop_requested() || std::chrono::steady_clock::now() >= absoluteDeadline) return failure();
        const QUrl url(QString::fromStdString(current), QUrl::StrictMode);
        // This existing in-process bridge pins the validated DNS answers. Its
        // random loopback authentication is not sent to the public server and
        // no system proxy configuration or credentials are read.
        client::QtTunnelBoundProxy proxy(std::nullopt, url, [](const QHostAddress& address) {
            return client::validateUpdateResolvedAddress(address.toString().toStdString()) ==
                client::UpdateDownloadPlanError::None;
        }, absoluteDeadline);
        if (!proxy.ready()) return failure();
        QNetworkAccessManager manager;
        manager.setProxy(proxy.proxy());
        manager.setCookieJar(nullptr);
        manager.setRedirectPolicy(QNetworkRequest::ManualRedirectPolicy);
        QNetworkRequest request(url);
        request.setTransferTimeout(20000);
        request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
        request.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
        request.setAttribute(QNetworkRequest::CacheSaveControlAttribute, false);
        request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
        request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
        request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
        request.setRawHeader("Accept", "application/json");
        request.setRawHeader("User-Agent", "Devour");
        request.setRawHeader("Accept-Encoding", "identity");
        request.setRawHeader("Connection", "close");
        QNetworkReply* reply = manager.get(request);
        reply->setReadBufferSize(static_cast<qint64>(client::MaxUpdateReleaseManifestBytes + 16384));
        QTimer cancellation, deadline;
        cancellation.setInterval(100);
        deadline.setSingleShot(true);
        const auto milliseconds = std::chrono::ceil<std::chrono::milliseconds>(
            absoluteDeadline - std::chrono::steady_clock::now()).count();
        if (milliseconds <= 0) { reply->abort(); return failure(); }
        deadline.setInterval(static_cast<int>(milliseconds));
        QByteArray body;
        bool failed = false, redirected = false;
        auto drain = [&] {
            if (failed || redirected) return;
            const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            if (status == 0) return;
            const auto encoding = reply->rawHeader("Content-Encoding").trimmed().toLower();
            if (!encoding.isEmpty() && encoding != "identity") { failed = true; reply->abort(); return; }
            if (redirectStatus(status)) { redirected = true; reply->abort(); return; }
            if (status != 200) { failed = true; reply->abort(); return; }
            if (reply->hasRawHeader("Content-Length")) {
                bool valid = false;
                const auto length = reply->rawHeader("Content-Length").toULongLong(&valid);
                if (!valid || length > client::MaxUpdateReleaseManifestBytes) {
                    failed = true; reply->abort(); return;
                }
            }
            while (reply->bytesAvailable() > 0) {
                const auto bytes = reply->read(8192);
                if (bytes.isEmpty() || static_cast<std::size_t>(bytes.size()) > remainingBytes) {
                    failed = true; reply->abort(); return;
                }
                remainingBytes -= static_cast<std::size_t>(bytes.size());
                body.append(bytes);
            }
        };
        QObject::connect(reply, &QNetworkReply::readyRead, &loop, drain);
        QObject::connect(reply, &QNetworkReply::finished, &loop, [&] { drain(); loop.quit(); });
        QObject::connect(&cancellation, &QTimer::timeout, &loop, [&] {
            if (stop.stop_requested()) { failed = true; reply->abort(); }
        });
        QObject::connect(&deadline, &QTimer::timeout, &loop, [&] { failed = true; reply->abort(); });
        if (reply->isFinished()) QTimer::singleShot(0, &loop, [&] { drain(); loop.quit(); });
        cancellation.start();
        deadline.start();
        loop.exec();
        cancellation.stop();
        deadline.stop();
        if (failed || stop.stop_requested() || std::chrono::steady_clock::now() >= absoluteDeadline) return failure();
        if (redirected) {
            const auto next = url.resolved(reply->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl())
                .toString(QUrl::FullyEncoded).toStdString();
            if (!isAllowedUpdateFeedRedirect(source, next, redirects)) return failure();
            current = next;
            ++redirects;
            continue;
        }
        if (reply->error() != QNetworkReply::NoError || body.isEmpty()) return failure();
        return {body.toStdString(), QStringLiteral("none")};
    }
}

} // namespace devour::app
