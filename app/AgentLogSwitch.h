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

    // The reset deletes the service's log files as well. The order is kept by
    // its owner until the service has carried it out: pending() is asked on
    // each synchronize(), done() is called once.
    void setErase(std::function<bool()> pending, std::function<void()> done);

    // Test seam: the first retry delay; it doubles up to five minutes.
    void setRetryMilliseconds(int milliseconds);

private:
    void finished(std::optional<bool> choice, bool erase, agent::LocalAgentError error);

    ClientFactory factory_;
    std::function<std::optional<bool>()> choice_;
    std::function<bool()> erasePending_;
    std::function<void()> eraseDone_;
    std::optional<bool> stored_;
    bool busy_{false};
    int firstRetryMilliseconds_{5000};
    int retryMilliseconds_{5000};
    QTimer retry_;
    std::jthread worker_;
};

} // namespace devour::app
