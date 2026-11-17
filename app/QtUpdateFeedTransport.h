#pragma once

#include "client/SignedPolicy.h"

#include <QString>
#include <functional>
#include <stop_token>
#include <string>
#include <string_view>

namespace devour::app {

struct UpdateFeedFetchResult {
    std::string document;
    QString errorCode{QStringLiteral("none")};
};

using UpdateFeedFetch = std::function<UpdateFeedFetchResult(
    const client::PolicyUpdateFeed&, std::stop_token)>;

[[nodiscard]] bool isSafeUpdateFeedUrl(std::string_view url);
[[nodiscard]] bool isValidUpdateFeedSource(const client::PolicyUpdateFeed& source);
[[nodiscard]] bool isAllowedUpdateFeedRedirect(const client::PolicyUpdateFeed& source,
    std::string_view target, unsigned redirectsAlreadyFollowed);

// Anonymous public metadata only. The existing OS routes are used without
// starting a VPN, changing adapters/routes, or contacting the local service.
// DNS answers are checked and pinned by the existing bounded Qt transport.
[[nodiscard]] UpdateFeedFetchResult fetchQtUpdateFeed(
    const client::PolicyUpdateFeed& source, std::stop_token stop);

} // namespace devour::app
