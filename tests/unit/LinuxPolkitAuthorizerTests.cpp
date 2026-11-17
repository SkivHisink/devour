#include "agent/linux/LinuxPolkitAuthorizer.h"

#include <deque>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace {

using devour::agent::ILinuxPolkitAuthorityTransport;
using devour::agent::LinuxAgentAuthorizationAction;
using devour::agent::LinuxAgentAuthorizationResult;
using devour::agent::LinuxPolkitAuthorizer;
using devour::agent::LinuxPolkitAuthorityResult;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class FakeTransport final : public ILinuxPolkitAuthorityTransport {
public:
    std::deque<LinuxPolkitAuthorityResult> results;
    std::vector<std::tuple<std::string, std::string, bool>> calls;
    bool throwOnCall{false};

    [[nodiscard]] LinuxPolkitAuthorityResult checkAuthorization(
        const std::string& uniqueSender,
        const std::string& actionId,
        const bool allowUserInteraction) override
    {
        calls.emplace_back(
            uniqueSender, actionId, allowUserInteraction);
        if (throwOnCall) {
            throw std::runtime_error("authority unavailable");
        }
        if (results.empty()) {
            return LinuxPolkitAuthorityResult::Authorized;
        }
        const auto result = results.front();
        results.pop_front();
        return result;
    }
};

void exactSenderActionAndInteractionReachAuthority()
{
    auto transport = std::make_shared<FakeTransport>();
    LinuxPolkitAuthorizer authorizer(transport);
    expect(
        authorizer.authorize(
            ":1.27",
            LinuxAgentAuthorizationAction::StageProfile,
            false) == LinuxAgentAuthorizationResult::Authorized,
        "stage authorization failed");
    expect(
        authorizer.authorize(
            ":1.28",
            LinuxAgentAuthorizationAction::Disconnect,
            true) == LinuxAgentAuthorizationResult::Authorized,
        "explicit interactive authorization failed");
    expect(
        transport->calls == std::vector<std::tuple<
            std::string,
            std::string,
            bool>>{
            {":1.27", "app.devour.client.agent.stage-profile", false},
            {":1.28", "app.devour.client.agent.disconnect", true},
        },
        "sender, action, or interaction flag changed");
}

void authorityResultsMapExactly()
{
    auto transport = std::make_shared<FakeTransport>();
    transport->results = {
        LinuxPolkitAuthorityResult::Authorized,
        LinuxPolkitAuthorityResult::Challenge,
        LinuxPolkitAuthorityResult::Denied,
        LinuxPolkitAuthorityResult::Unavailable,
    };
    LinuxPolkitAuthorizer authorizer(transport);
    const std::vector<LinuxAgentAuthorizationResult> expected{
        LinuxAgentAuthorizationResult::Authorized,
        LinuxAgentAuthorizationResult::AuthenticationRequired,
        LinuxAgentAuthorizationResult::Denied,
        LinuxAgentAuthorizationResult::Unavailable,
    };
    for (const auto result : expected) {
        expect(
            authorizer.authorize(
                ":1.42",
                LinuxAgentAuthorizationAction::Connect,
                false) == result,
            "polkit authority result mapping changed");
    }
}

void everyAgentActionCanAuthorizeWithoutInteraction()
{
    auto transport = std::make_shared<FakeTransport>();
    LinuxPolkitAuthorizer authorizer(transport);
    const std::vector<std::pair<LinuxAgentAuthorizationAction, std::string>> actions{
        {LinuxAgentAuthorizationAction::StageProfile,
         "app.devour.client.agent.stage-profile"},
        {LinuxAgentAuthorizationAction::Connect,
         "app.devour.client.agent.connect"},
        {LinuxAgentAuthorizationAction::Disconnect,
         "app.devour.client.agent.disconnect"},
    };
    for (const auto& [action, actionId] : actions) {
        expect(
            authorizer.authorize(":1.42", action, false) ==
                LinuxAgentAuthorizationResult::Authorized,
            "non-interactive authorization failed for " + actionId);
        expect(
            transport->calls.back() ==
                std::tuple<std::string, std::string, bool>{
                    ":1.42", actionId, false},
            "non-interactive action or sender changed for " + actionId);
    }
    expect(transport->calls.size() == actions.size(),
           "non-interactive authorization repeated an authority call");
}

void everyAgentActionKeepsChallengeAndDenialClosed()
{
    const std::vector<LinuxAgentAuthorizationAction> actions{
        LinuxAgentAuthorizationAction::StageProfile,
        LinuxAgentAuthorizationAction::Connect,
        LinuxAgentAuthorizationAction::Disconnect,
    };
    for (const auto action : actions) {
        auto transport = std::make_shared<FakeTransport>();
        transport->results = {
            LinuxPolkitAuthorityResult::Challenge,
            LinuxPolkitAuthorityResult::Denied,
        };
        LinuxPolkitAuthorizer authorizer(transport);
        expect(
            authorizer.authorize(":1.42", action, false) ==
                LinuxAgentAuthorizationResult::AuthenticationRequired,
            "non-interactive challenge authorized an agent action");
        expect(
            authorizer.authorize(":1.42", action, false) ==
                LinuxAgentAuthorizationResult::Denied,
            "non-interactive denial authorized an agent action");
        expect(
            transport->calls.size() == 2U &&
                !std::get<2>(transport->calls[0]) &&
                !std::get<2>(transport->calls[1]),
            "challenge or denial retried with user interaction");
    }
}

void invalidSenderStopsBeforeAuthority()
{
    auto transport = std::make_shared<FakeTransport>();
    LinuxPolkitAuthorizer authorizer(transport);
    expect(
        authorizer.authorize(
            "app.devour.client.Client",
            LinuxAgentAuthorizationAction::Connect,
            false) == LinuxAgentAuthorizationResult::Denied &&
            transport->calls.empty(),
        "non-unique sender reached polkit authority");
}

void noneActionStopsBeforeAuthority()
{
    auto transport = std::make_shared<FakeTransport>();
    LinuxPolkitAuthorizer authorizer(transport);
    expect(
        authorizer.authorize(
            ":1.99",
            LinuxAgentAuthorizationAction::None,
            false) == LinuxAgentAuthorizationResult::Denied &&
            transport->calls.empty(),
        "empty action reached polkit authority");
}

void authorityExceptionFailsClosed()
{
    auto transport = std::make_shared<FakeTransport>();
    transport->throwOnCall = true;
    LinuxPolkitAuthorizer authorizer(transport);
    expect(
        authorizer.authorize(
            ":1.77",
            LinuxAgentAuthorizationAction::Connect,
            false) == LinuxAgentAuthorizationResult::Unavailable &&
            transport->calls.size() == 1U,
        "authority exception escaped or authorized mutation");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"sender action interaction exact", exactSenderActionAndInteractionReachAuthority},
        {"authority result mapping exact", authorityResultsMapExactly},
        {"all actions authorize without interaction", everyAgentActionCanAuthorizeWithoutInteraction},
        {"all actions challenge and denial fail closed", everyAgentActionKeepsChallengeAndDenialClosed},
        {"invalid sender stops before authority", invalidSenderStopsBeforeAuthority},
        {"none action stops before authority", noneActionStopsBeforeAuthority},
        {"authority exception fails closed", authorityExceptionFailsClosed},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
