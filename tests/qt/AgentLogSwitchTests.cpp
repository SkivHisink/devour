#include "app/AgentLogSwitch.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QThread>

#include <atomic>
#include <iostream>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <vector>

namespace {

using namespace devour::agent;
using devour::app::AgentLogSwitch;

void expect(const bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

struct Service {
    std::mutex mutex;
    std::vector<bool> requests;
    std::vector<LocalAgentError> replies;
    std::vector<LocalAgentError> eraseReplies;
    unsigned erased{};
    std::function<void()> beforeReply;

    std::vector<bool> seen()
    {
        const std::lock_guard lock(mutex);
        return requests;
    }
};

class Client final : public ILocalAgentClient {
public:
    explicit Client(Service& service) : service_(service) {}
    LocalAgentCapabilities capabilities() override { return {}; }
    LocalAgentResult stageProfile(StageProfileRequest) override { return {}; }
    LocalAgentError setDiagnosticsLogging(const bool enabled) override
    {
        if (service_.beforeReply) service_.beforeReply();
        const std::lock_guard lock(service_.mutex);
        service_.requests.push_back(enabled);
        if (service_.replies.empty()) return LocalAgentError::None;
        const auto reply = service_.replies.front();
        service_.replies.erase(service_.replies.begin());
        return reply;
    }
    LocalAgentError eraseDiagnosticLog() override
    {
        const std::lock_guard lock(service_.mutex);
        ++service_.erased;
        if (service_.eraseReplies.empty()) return LocalAgentError::None;
        const auto reply = service_.eraseReplies.front();
        service_.eraseReplies.erase(service_.eraseReplies.begin());
        return reply;
    }

private:
    Service& service_;
};

bool waitForRequests(Service& service, const std::size_t count)
{
    QElapsedTimer elapsed;
    elapsed.start();
    while (service.seen().size() < count && elapsed.elapsed() < 5000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(1);
    }
    return service.seen().size() >= count;
}

void settle()
{
    QElapsedTimer elapsed;
    elapsed.start();
    while (elapsed.elapsed() < 150) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(1);
    }
}

AgentLogSwitch::ClientFactory clientFor(Service& service)
{
    return [&service] { return std::make_unique<Client>(service); };
}

void sendsTheChoiceOnceAndAfterEachChange()
{
    Service service;
    std::atomic<bool> wanted{false};
    AgentLogSwitch logSwitch(clientFor(service), [&wanted] { return wanted.load(); });
    logSwitch.synchronize();
    expect(waitForRequests(service, 1U), "the stored choice was not sent at start");
    settle();
    logSwitch.synchronize();
    settle();
    expect(service.seen() == std::vector<bool>{false}, "an unchanged choice was sent again");
    wanted = true;
    logSwitch.synchronize();
    expect(waitForRequests(service, 2U), "a changed choice was not sent");
    settle();
    expect(service.seen() == std::vector<bool>({false, true}), "a changed choice was sent wrongly");
}

void keepsTheLastChoiceMadeDuringACall()
{
    Service service;
    std::atomic<bool> wanted{false};
    service.beforeReply = [] { QThread::msleep(50); };
    AgentLogSwitch logSwitch(clientFor(service), [&wanted] { return wanted.load(); });
    logSwitch.synchronize();
    wanted = true;
    logSwitch.synchronize();
    expect(waitForRequests(service, 2U), "a change made during a call was lost");
    settle();
    expect(service.seen() == std::vector<bool>({false, true}), "the last choice did not win");
}

void retriesUntilTheServiceAnswers()
{
    Service service;
    service.replies = {LocalAgentError::Unavailable, LocalAgentError::Unavailable, LocalAgentError::None};
    AgentLogSwitch logSwitch(clientFor(service), [] { return false; });
    logSwitch.setRetryMilliseconds(5);
    logSwitch.synchronize();
    expect(waitForRequests(service, 3U), "an unreachable service was not asked again");
    settle();
    expect(service.seen().size() == 3U, "a confirmed choice was sent again");
}

void anUntouchedSwitchSendsNothing()
{
    Service service;
    std::atomic<bool> touched{false};
    AgentLogSwitch logSwitch(clientFor(service),
        [&touched] { return touched ? std::optional<bool>{true} : std::nullopt; });
    logSwitch.synchronize();
    settle();
    expect(service.seen().empty(), "a default overrode the choice the service remembers");
    touched = true;
    logSwitch.synchronize();
    expect(waitForRequests(service, 1U) && service.seen().front(), "an explicit choice was not sent");
}

void aRefusalDoesNotDisableTheSwitch()
{
    // A service that restarts under the call looks like one without the switch.
    Service service;
    service.replies = {LocalAgentError::CapabilityUnavailable};
    std::atomic<bool> wanted{false};
    AgentLogSwitch logSwitch(clientFor(service), [&wanted] { return wanted.load(); });
    logSwitch.synchronize();
    expect(waitForRequests(service, 1U), "the service was not asked");
    settle();
    expect(service.seen().size() == 1U, "a refused choice was repeated without a pause");
    wanted = true;
    logSwitch.synchronize();
    expect(waitForRequests(service, 2U) && service.seen().back(), "a refusal ignored the next change");
}

void erasesOnceEvenIfTheServiceAnswersLater()
{
    Service service;
    service.eraseReplies = {LocalAgentError::Unavailable, LocalAgentError::Unavailable};
    std::atomic<bool> pending{false};
    unsigned done = 0U;
    AgentLogSwitch logSwitch(clientFor(service), [] { return std::optional<bool>{}; });
    logSwitch.setErase([&pending] { return pending.load(); }, [&] { pending = false; ++done; });
    logSwitch.setRetryMilliseconds(5);
    logSwitch.synchronize();
    settle();
    expect(service.erased == 0U, "the log was erased without an order");
    pending = true;
    logSwitch.synchronize();
    settle();
    expect(service.erased == 3U && done == 1U && !pending, "the order to erase was lost or repeated");
    logSwitch.synchronize();
    settle();
    expect(service.erased == 3U && service.seen().empty(), "a finished order was sent again or touched the switch");
}

void erasesAfterTheChoice()
{
    // The reset turns the log back on and then empties it.
    Service service;
    std::atomic<bool> pending{true};
    AgentLogSwitch logSwitch(clientFor(service), [] { return true; });
    logSwitch.setErase([&pending] { return pending.load(); }, [&pending] { pending = false; });
    service.beforeReply = [&service] { expect(service.erased == 0U, "the log was erased before the choice"); };
    logSwitch.synchronize();
    settle();
    expect(service.seen() == std::vector<bool>{true} && service.erased == 1U && !pending,
        "the choice and the erase did not both reach the service");
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication application(argc, argv);
    try {
        sendsTheChoiceOnceAndAfterEachChange();
        keepsTheLastChoiceMadeDuringACall();
        retriesUntilTheServiceAnswers();
        anUntouchedSwitchSendsNothing();
        aRefusalDoesNotDisableTheSwitch();
        erasesOnceEvenIfTheServiceAnswersLater();
        erasesAfterTheChoice();
        // No transport on this platform: nothing to do and nothing to crash.
        AgentLogSwitch(AgentLogSwitch::ClientFactory{}, [] { return false; }).synchronize();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
