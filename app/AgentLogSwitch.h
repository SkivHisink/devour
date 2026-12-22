#pragma once

#include "agent/LocalAgentContract.h"

#include <QObject>
#include <QTimer>

#include <functional>
#include <memory>
#include <optional>
#include <thread>

namespace devour::app {

// Carries the "Diagnostic log" switch to the VPN service, whose own log is the
// larger one. The service remembers the choice; it is sent at start and on
// each change, and again later while the service is not reachable. A user who
// never touched the switch sends nothing: the service serves every user of the
// computer, and a default must not undo another user's choice.
class AgentLogSwitch final : public QObject {
public:
    using ClientFactory = std::function<std::unique_ptr<agent::ILocalAgentClient>()>;

    AgentLogSwitch(ClientFactory factory, std::function<std::optional<bool>()> choice, QObject* parent = nullptr);
    ~AgentLogSwitch() override;

    void synchronize();

    // Test seam: the first retry delay; it doubles up to five minutes.
    void setRetryMilliseconds(int milliseconds);

private:
    void finished(bool enabled, agent::LocalAgentError error);

    ClientFactory factory_;
    std::function<std::optional<bool>()> choice_;
    std::optional<bool> stored_;
    bool busy_{false};
    int firstRetryMilliseconds_{5000};
    int retryMilliseconds_{5000};
    QTimer retry_;
    std::jthread worker_;
};

} // namespace devour::app
