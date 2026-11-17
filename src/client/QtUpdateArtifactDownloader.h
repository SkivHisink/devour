#pragma once
#include "agent/LocalAgentContract.h"
#include "client/UpdateDownloadPlan.h"
#include <QIODevice>
#include <QString>
#include <functional>
#include <optional>
#include <stop_token>

namespace devour::client {
struct QtUpdateDownloadRoute {
    bool required{true};
    bool directConsent{false};
    std::optional<agent::LocalAgentTunnelRoute> captured;
};
struct QtUpdateArtifactDownloadResult {
    QString path;
    UpdateDownloadPlanError error{UpdateDownloadPlanError::InvalidRequest};
    bool downloaded() const { return error == UpdateDownloadPlanError::None && !path.isEmpty(); }
};
// QIODevice seam for offline synthetic byte streams. Does not open network,
// files, native engines, privileged state or processes.
UpdateDownloadPlanError copyAndVerifyUpdateStream(QIODevice& source, QIODevice& destination,
    const UpdateDownloadTarget&, std::stop_token = {}, std::function<void(quint64)> progress = {});
// Called on a lifecycle worker, never the GUI thread. The captured route is
// immutable for the whole operation; a missing required route is terminal.
QtUpdateArtifactDownloadResult downloadQtUpdateArtifact(const UpdateDownloadPlan&,
    QtUpdateDownloadRoute, const QString& cacheDirectory, std::stop_token,
    std::function<void(quint64)> progress = {});
} // namespace devour::client
