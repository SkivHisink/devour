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
using devour::agent::LinuxNetworkRestoreStatus;
using devour::agent::LinuxPolkitAuthorizer;
using devour::agent::LinuxPolkitAuthorityResult;
using devour::agent::LinuxRestoreSession;
using devour::agent::restoreLinuxNetworkWithPolkit;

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
    std::deque<std::optional<LinuxRestoreSession>> sessions;
    std::vector<std::string> sessionCalls;

    [[nodiscard]] std::optional<std::uint32_t> senderUid(const std::string&) override { return 1000U; }

    [[nodiscard]] std::optional<LinuxRestoreSession> restoreSession(const std::string& sender) override
    {
        sessionCalls.push_back(sender);
        if (sessions.empty()) return std::nullopt;
        const auto result = sessions.front();
        sessions.pop_front();
        return result;
    }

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
        {LinuxAgentAuthorizationAction::ManageOtherOwner,
         "app.devour.client.agent.manage-other-owner"},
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
        LinuxAgentAuthorizationAction::ManageOtherOwner,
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

void activeSessionOwnerCanRestoreWithoutPrompt()
{
    auto transport = std::make_shared<FakeTransport>();
    const LinuxRestoreSession active{.senderUid = 1000U, .sessionUid = 1000U, .activeLocal = true};
    transport->sessions = {active, active, active, active};
    LinuxPolkitAuthorizer authorizer(transport);
    unsigned mutations = 0U;
    const std::vector<std::string> fixedDebt{"table:inet:devour_journal"};
    const auto restore = [&] {
        return ++mutations == 1U ? fixedDebt : std::vector<std::string>{};
    };
    const auto partial = restoreLinuxNetworkWithPolkit(authorizer, ":1.42", true, restore);
    expect(partial.status == LinuxNetworkRestoreStatus::Incomplete && partial.remaining == fixedDebt && mutations == 1U,
        "authorized teardown lost its named debt");
    const auto clean = restoreLinuxNetworkWithPolkit(authorizer, ":1.42", false, restore);
    expect(clean.status == LinuxNetworkRestoreStatus::Restored && clean.remaining.empty() && mutations == 2U,
        "authorized teardown failed to prove the restored baseline");
    expect(transport->calls == std::vector<std::tuple<std::string, std::string, bool>>(2U,
               {":1.42", "app.devour.client.agent.restore-network", false}),
        "restore changed its PolicyKit sender, action or interaction option");
    expect(transport->sessionCalls == std::vector<std::string>(4U, ":1.42"),
        "restore did not recheck the same bus sender before teardown");
}

void inactiveAndSshSessionsMustAuthenticate()
{
    using Authority = LinuxPolkitAuthorityResult;
    using Status = LinuxNetworkRestoreStatus;
    const LinuxRestoreSession inactive{.senderUid = 1000U, .sessionUid = 1000U};
    const LinuxRestoreSession withoutSeat{.senderUid = 1000U};
    for (const auto& session : {inactive, withoutSeat}) {
        auto transport = std::make_shared<FakeTransport>();
        transport->sessions = {session, session, session, session, session, session};
        transport->results = {
            Authority::Challenge,                           // no interaction requested
            Authority::Challenge, Authority::Denied,        // challenge dismissed
            Authority::Challenge, Authority::Unavailable,   // unavailable authentication agent
            Authority::Authorized,                          // blanket or cached grant
            Authority::Challenge, Authority::Authorized,    // new authentication
        };
        LinuxPolkitAuthorizer authorizer(transport);
        unsigned mutations = 0U;
        const auto restore = [&] {
            ++mutations;
            return std::vector<std::string>{};
        };
        expect(restoreLinuxNetworkWithPolkit(authorizer, ":1.42", false, restore).status == Status::Denied,
            "off-seat caller was allowed to restore without an interactive request");
        for (const auto status : {Status::Denied, Status::Unavailable, Status::Denied}) {
            expect(restoreLinuxNetworkWithPolkit(authorizer, ":1.42", true, restore).status == status && mutations == 0U,
                "cancelled, unavailable or unconditional authorization mutated the network");
        }
        expect(restoreLinuxNetworkWithPolkit(authorizer, ":1.42", true, restore).status == Status::Restored && mutations == 1U,
            "a fresh interactive authorization did not permit restoration");
        const auto action = "app.devour.client.agent.restore-network-interactive";
        expect(transport->calls == std::vector<std::tuple<std::string, std::string, bool>>{
               {":1.42", action, false}, {":1.42", action, false}, {":1.42", action, true},
               {":1.42", action, false}, {":1.42", action, true}, {":1.42", action, false},
               {":1.42", action, false}, {":1.42", action, true}},
            "off-seat restore did not use its one-shot administrator challenge");
    }
}

void mismatchedOrVanishedOwnerCannotRestore()
{
    using Status = LinuxNetworkRestoreStatus;
    auto transport = std::make_shared<FakeTransport>();
    const LinuxRestoreSession stranger{.senderUid = 1001U, .sessionUid = 1000U, .activeLocal = true};
    const LinuxRestoreSession owner{.senderUid = 1000U, .sessionUid = 1000U, .activeLocal = true};
    const LinuxRestoreSession inactive{.senderUid = 1000U, .sessionUid = 1000U};
    transport->sessions = {stranger, std::nullopt, owner, std::nullopt, owner, inactive, owner, stranger};
    LinuxPolkitAuthorizer authorizer(transport);
    unsigned mutations = 0U;
    const auto restore = [&] {
        ++mutations;
        return std::vector<std::string>{};
    };
    for (const auto status : {Status::Denied, Status::Unavailable, Status::Unavailable, Status::Denied, Status::Denied}) {
        expect(restoreLinuxNetworkWithPolkit(authorizer, ":1.42", true, restore).status == status && mutations == 0U,
            "missing or mismatched session authorized network mutation");
    }
    expect(transport->calls.size() == 3U, "missing or mismatched initial session reached PolicyKit");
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
        {"active logind session owner can restore without a prompt", activeSessionOwnerCanRestoreWithoutPrompt},
        {"off-seat restore needs fresh interactive authorization", inactiveAndSshSessionsMustAuthenticate},
        {"session ownership must survive authorization", mismatchedOrVanishedOwnerCannotRestore},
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
