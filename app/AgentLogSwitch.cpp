#include "app/AgentLogSwitch.h"

#include <algorithm>
#include <utility>

namespace devour::app {

AgentLogSwitch::AgentLogSwitch(ClientFactory factory, std::function<std::optional<bool>()> choice,
    QObject* const parent)
    : QObject(parent), factory_(std::move(factory)), choice_(std::move(choice))
{
    retry_.setSingleShot(true);
    connect(&retry_, &QTimer::timeout, this, [this] { synchronize(); });
}

// The call has its own short transport deadline, so this wait is bounded.
AgentLogSwitch::~AgentLogSwitch()
{
    if (worker_.joinable()) worker_.join();
}

void AgentLogSwitch::setRetryMilliseconds(const int milliseconds)
{
    firstRetryMilliseconds_ = retryMilliseconds_ = milliseconds;
}

void AgentLogSwitch::setErase(std::function<bool()> pending, std::function<void()> done)
{
    erasePending_ = std::move(pending);
    eraseDone_ = std::move(done);
}

void AgentLogSwitch::synchronize()
{
    if (!factory_ || busy_) return;
    auto choice = choice_();
    if (stored_ == choice) choice.reset();
    const bool erase = erasePending_ && erasePending_();
    retry_.stop();
    if (!choice && !erase) return;
    busy_ = true;
    if (worker_.joinable()) worker_.join();
    // Its own thread: this never waits behind Start or Stop, and they never
    // wait behind it.
    worker_ = std::jthread([this, choice, erase] {
        auto error = agent::LocalAgentError::Unavailable;
        try {
            if (const auto client = factory_()) {
                error = choice ? client->setDiagnosticsLogging(*choice) : agent::LocalAgentError::None;
                if (error == agent::LocalAgentError::None && erase) error = client->eraseDiagnosticLog();
            }
        } catch (...) {
            error = agent::LocalAgentError::Unavailable;
        }
        QMetaObject::invokeMethod(this, [this, choice, erase, error] { finished(choice, erase, error); },
            Qt::QueuedConnection);
    });
}

void AgentLogSwitch::finished(const std::optional<bool> choice, const bool erase,
    const agent::LocalAgentError error)
{
    busy_ = false;
    if (error == agent::LocalAgentError::None) {
        if (choice) stored_ = choice;
        if (erase) eraseDone_();
        retryMilliseconds_ = firstRetryMilliseconds_;
        // The user may have changed the switch again during the call.
        synchronize();
        return;
    }
    stored_.reset();
    retry_.start(retryMilliseconds_);
    retryMilliseconds_ = (std::min)(retryMilliseconds_ * 2, 300000);
}

} // namespace devour::app
