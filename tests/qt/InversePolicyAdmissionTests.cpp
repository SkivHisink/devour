#include "app/ClientLifecycleComposition.h"
#include "app/SplitTunnelSettings.h"
#include "failover/IMultiTunnelAgent.h"

#include <QCoreApplication>

#include <iostream>
#include <functional>
#include <memory>
#include <stdexcept>
#include <vector>

namespace {
using namespace devour;

void expect(const bool value, const char* message)
{
    if (!value) throw std::runtime_error(message);
}

class Client final : public agent::ILocalAgentClient {
public:
    agent::LocalAgentCapabilities capabilities() override { ++calls; return {
        .inverseSplitTunnelAvailable = true, .applicationSplitTunnelAvailable = true}; }
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override { ++calls; return {}; }
    agent::LocalAgentResult setSplitTunnelPolicy(agent::SplitTunnelPolicy policy) override
    {
        ++calls;
        policies.push_back(std::move(policy));
        if (onPolicy) onPolicy();
        if (nextError == agent::LocalAgentError::None) retained = policies.back();
        return {nextError};
    }
    agent::LocalAgentSessionResult connectSession(agent::LocalAgentSessionSelection selection,
        std::string, agent::SplitTunnelPolicy policy) override
    {
        ++connects;
        if (onConnect) onConnect();
        if (connectError != agent::LocalAgentError::None) return {.error = connectError};
        if (retained != policy) return {.error = typedRecovery && policy == agent::SplitTunnelPolicy{}
            ? agent::LocalAgentError::SplitPolicyRecoveryRequired : agent::LocalAgentError::Rejected};
        return {.state = agent::LocalAgentConnectionState::Connected, .selection = std::move(selection)};
    }
    agent::LocalAgentSessionResult connectSession(agent::LocalAgentSessionSelection selection,
        std::string key, agent::SplitTunnelPolicy policy,
        std::optional<agent::protection::Generation> authority) override
    {
        authorities.push_back(authority);
        if (requireAuthority && (!authority || authority->value == 0U ||
            agent::protection::isZeroSessionId(authority->machineSessionId)))
            return {.error = agent::LocalAgentError::CapabilityUnavailable};
        return connectSession(std::move(selection), std::move(key), std::move(policy));
    }
    unsigned calls{0U};
    unsigned connects{0U};
    agent::SplitTunnelPolicy retained;
    agent::LocalAgentError nextError{agent::LocalAgentError::None};
    agent::LocalAgentError connectError{agent::LocalAgentError::None};
    bool typedRecovery{true};
    bool requireAuthority{false};
    std::vector<std::optional<agent::protection::Generation>> authorities;
    std::function<void()> onConnect;
    std::function<void()> onPolicy;
    std::vector<agent::SplitTunnelPolicy> policies;
};

void productionFactoryForwardsAuthorityToEveryPrimaryPath()
{
    for (const bool prepare : {false, true}) {
        auto client = std::make_unique<Client>();
        auto* observed = client.get();
        observed->requireAuthority = true;
        auto wrapper = app::makeLocalAgentVpnAgentForClient(
            {.profileId = "fixture", .deviceId = "device", .manifestVersion = 1U}, std::move(client), {});
        auto* control = dynamic_cast<agent::ILocalAgentSessionControl*>(wrapper.get());
        auto* multi = dynamic_cast<failover::IMultiTunnelAgent*>(wrapper.get());
        expect(control && multi, "production factory lost session-control or multi-tunnel interface");
        agent::protection::Generation authority{.value = 17U};
        authority.machineSessionId[0] = 1U;
        control->setReconnectAuthority(authority);
        expect(observed->authorities.empty() && observed->calls == 0U,
            "production authority setter performed native IPC");
        wrapper->enableKillSwitch();
        const failover::Candidate candidate{.id = "candidate", .protocol = "wireguard"};
        const auto error = prepare ? multi->prepare(candidate).errorCode : wrapper->connect(candidate).errorCode;
        expect(error.empty() && observed->connects == 1U &&
            observed->authorities == std::vector<std::optional<agent::protection::Generation>>{authority},
            "production factory dropped reconnect authority before native Connect/primary Prepare");
    }
}

void disconnectedAdmissionRetainsUntilExplicitOff()
{
    auto client = std::make_shared<Client>();
    auto admit = app::makeSplitTunnelPolicyAdmission(client);
    expect(admit({}).succeeded() && client->calls == 1U, "fresh explicit Off did not reconcile retained service intent");
    const agent::SplitTunnelPolicy exclude{.mode = agent::SplitTunnelMode::Exclude,
        .prefixes = {{0x08080800U, 24U}}};
    expect(admit(exclude).succeeded() && client->calls == 2U && client->policies.back() == exclude,
        "fresh enabled exclusions did not explicitly admit their startup policy");
    const agent::SplitTunnelPolicy include{.mode = agent::SplitTunnelMode::Include,
        .domains = {"example.test"}};
    expect(admit(include).succeeded() && client->policies.back() == include,
        "disconnected Include did not reach the service");
    expect(!admit(exclude).succeeded() && client->calls == 3U,
        "conflicting exclusion silently replaced retained inverse policy");
    client->nextError = agent::LocalAgentError::Rejected;
    expect(!admit({}).succeeded(), "failed release was acknowledged");
    expect(!admit(exclude).succeeded() && client->calls == 4U,
        "failed release forgot retained inverse state");
    client->nextError = agent::LocalAgentError::None;
    expect(admit({}).succeeded() && client->policies.back().mode == agent::SplitTunnelMode::Off,
        "explicit Off did not release inverse state");
    expect(admit(exclude).succeeded() && client->calls == 6U,
        "exclusions remained fenced after confirmed Off");
}

void unsupportedAgentNeverBecomesAdmitted()
{
    auto client = std::make_shared<Client>();
    client->nextError = agent::LocalAgentError::CapabilityUnavailable;
    auto admit = app::makeSplitTunnelPolicyAdmission(client);
    expect(admit({.mode = agent::SplitTunnelMode::Include, .domains = {"example.test"}}).error ==
        agent::LocalAgentError::CapabilityUnavailable, "unsupported service capability was hidden");
    expect(admit({}).error == agent::LocalAgentError::CapabilityUnavailable && client->calls == 2U,
        "unavailable explicit Off was treated as confirmed release");
    expect(!admit({.mode = agent::SplitTunnelMode::Off, .domains = {"bad.test"}}).succeeded() &&
        client->calls == 2U, "invalid policy reached the transport");
}

void noIntentConnectReconcilesRetainedPolicyBeforeBinding()
{
    for (const auto retained : {agent::SplitTunnelPolicy{.mode = agent::SplitTunnelMode::Include,
             .domains = {"example.test"}},
             agent::SplitTunnelPolicy{.mode = agent::SplitTunnelMode::Include,
                 .applicationsMode = agent::SplitTunnelMode::Include, .executables = {"C:\\Apps\\browser.exe"}},
             agent::SplitTunnelPolicy{.mode = agent::SplitTunnelMode::Exclude,
                 .applicationsMode = agent::SplitTunnelMode::Exclude, .executables = {"C:\\Apps\\browser.exe"}}}) {
        auto client = std::make_unique<Client>();
        auto* observed = client.get();
        observed->retained = retained;
        auto settings = std::make_shared<app::SplitTunnelSettings>();
        settings->set({}, {}, true);
        auto wrapper = app::makeLocalAgentVpnAgentForClient(
            {.profileId = "fixture", .deviceId = "device", .manifestVersion = 1U}, std::move(client), settings);
        wrapper->enableKillSwitch();
        expect(wrapper->connect({.id = "candidate", .protocol = "wireguard"}).connected &&
            observed->connects == 2U && observed->policies == std::vector<agent::SplitTunnelPolicy>{{}},
            "no-intent Connect remained blocked by a retained site/application policy");
    }
}

void failedNoIntentRepairStopsAllConnectPathsAndCanRetry()
{
    auto client = std::make_unique<Client>();
    auto* observed = client.get();
    observed->retained = {.mode = agent::SplitTunnelMode::Include, .domains = {"example.test"}};
    observed->nextError = agent::LocalAgentError::Unavailable;
    auto settings = std::make_shared<app::SplitTunnelSettings>();
    settings->set({}, "capability", true);
    auto wrapper = app::makeLocalAgentVpnAgentForClient(
        {.profileId = "fixture", .deviceId = "device", .manifestVersion = 1U}, std::move(client), settings);
    auto* multi = dynamic_cast<failover::IMultiTunnelAgent*>(wrapper.get());
    wrapper->enableKillSwitch();
    const failover::Candidate candidate{.id = "candidate", .protocol = "wireguard"};
    expect(wrapper->connect(candidate).errorCode == "split_policy_update_failed" &&
        multi->prepare(candidate).errorCode == "split_policy_update_failed" &&
        multi->prepareStandby(candidate).errorCode == "split_policy_update_failed" && observed->connects == 2U,
        "failed no-intent repair sent Connect/Prepare or hid the policy error");
    observed->nextError = agent::LocalAgentError::None;
    expect(wrapper->connect(candidate).connected && observed->connects == 4U,
        "same-principal repair could not retry after service recovery");
}

void emptyPolicyWithoutNoIntentAuthorityNeverAutoReleases()
{
    auto client = std::make_unique<Client>();
    auto* observed = client.get();
    observed->retained = {.mode = agent::SplitTunnelMode::Include, .domains = {"example.test"}};
    auto settings = std::make_shared<app::SplitTunnelSettings>();
    // Enabled exclusions awaiting DNS, or a pending mutation, must never be
    // inferred from an empty wire policy. The controller owns this authority.
    settings->set({});
    auto wrapper = app::makeLocalAgentVpnAgentForClient(
        {.profileId = "fixture", .deviceId = "device", .manifestVersion = 1U}, std::move(client), settings);
    wrapper->enableKillSwitch();
    expect(!wrapper->connect({.id = "candidate", .protocol = "wireguard"}).connected && observed->policies.empty(),
        "empty policy released retained protection without no-intent authority");
}

void genericConnectRefusalNeverAuthorizesOffOrPrimaryRetry()
{
    for (const bool prepare : {false, true}) {
        for (const auto error : {agent::LocalAgentError::Rejected, agent::LocalAgentError::Unavailable,
                 agent::LocalAgentError::CapabilityUnavailable, agent::LocalAgentError::AuthenticationRequired}) {
        auto client = std::make_unique<Client>();
        auto* observed = client.get();
        const agent::SplitTunnelPolicy retained{.mode = agent::SplitTunnelMode::Include, .domains = {"example.test"}};
        observed->retained = retained;
        observed->connectError = error;
        auto settings = std::make_shared<app::SplitTunnelSettings>();
        settings->set({}, "admission", true);
        auto wrapper = app::makeLocalAgentVpnAgentForClient(
            {.profileId = "fixture", .deviceId = "device", .manifestVersion = 1U}, std::move(client), settings);
        wrapper->enableKillSwitch();
        auto* multi = dynamic_cast<failover::IMultiTunnelAgent*>(wrapper.get());
        const failover::Candidate candidate{.id = "candidate", .protocol = "wireguard"};
        const auto result = prepare ? multi->prepare(candidate).errorCode : wrapper->connect(candidate).errorCode;
        expect(result == agent::localAgentErrorCode(error) && observed->connects == 1U &&
            observed->policies.empty() && observed->retained == retained,
            "generic Connect refusal triggered Off or an extra primary admission");
        expect(settings->snapshot().validationError == "admission",
            "generic Connect refusal changed the failed admission snapshot");
        }
    }
}

void alreadyOffPrimarySkipsPreflightAndPrepareRecoversLikeDirectConnect()
{
    for (const bool prepare : {false, true}) {
        for (const bool retained : {false, true}) {
            auto client = std::make_unique<Client>();
            auto* observed = client.get();
            if (retained) observed->retained = {.mode = agent::SplitTunnelMode::Include,
                .domains = {"example.test"}};
            auto settings = std::make_shared<app::SplitTunnelSettings>();
            settings->set({}, {}, true);
            auto wrapper = app::makeLocalAgentVpnAgentForClient(
                {.profileId = "fixture", .deviceId = "device", .manifestVersion = 1U}, std::move(client), settings);
            wrapper->enableKillSwitch();
            const failover::Candidate candidate{.id = "candidate", .protocol = "wireguard"};
            auto* multi = dynamic_cast<failover::IMultiTunnelAgent*>(wrapper.get());
            const auto error = prepare ? multi->prepare(candidate).errorCode : wrapper->connect(candidate).errorCode;
            expect(error.empty() && observed->connects == (retained ? 2U : 1U) &&
                observed->policies.size() == (retained ? 1U : 0U),
                "primary prepare/direct did not skip clean Off or recover retained policy exactly once");
        }
    }
}

void typedRecoveryIsBoundedAndRevalidatesCurrentIntent()
{
    for (const bool changedIntent : {false, true}) {
        auto client = std::make_unique<Client>();
        auto* observed = client.get();
        observed->retained = {.mode = agent::SplitTunnelMode::Include, .domains = {"example.test"}};
        auto settings = std::make_shared<app::SplitTunnelSettings>();
        settings->set({}, {}, true);
        observed->onConnect = [&] {
            if (changedIntent) settings->set({}, "admission", false);
            else observed->connectError = agent::LocalAgentError::SplitPolicyRecoveryRequired;
        };
        auto wrapper = app::makeLocalAgentVpnAgentForClient(
            {.profileId = "fixture", .deviceId = "device", .manifestVersion = 1U}, std::move(client), settings);
        wrapper->enableKillSwitch();
        const auto result = wrapper->connect({.id = "candidate", .protocol = "wireguard"});
        expect(result.errorCode == (changedIntent ? "split_policy_invalid" : "split_policy_recovery_required") &&
            observed->connects == (changedIntent ? 1U : 2U) && observed->policies.size() == (changedIntent ? 0U : 1U),
            "typed recovery looped or released policy after no-intent authority changed");
    }
}

void currentServicePolicyIsCheckedAfterRestartOrOtherProcessChange()
{
    for (const bool prepare : {false, true}) {
        auto client = std::make_unique<Client>();
        auto* observed = client.get();
        auto settings = std::make_shared<app::SplitTunnelSettings>();
        settings->set({}, {}, true);
        // The service may reload/change durable policy after startup's Off
        // acknowledgement, before the primary request reaches admission.
        observed->onConnect = [&] {
            if (observed->connects == 1U) observed->retained = {.mode = agent::SplitTunnelMode::Include,
                .applicationsMode = agent::SplitTunnelMode::Include, .executables = {"C:\\Apps\\new.exe"}};
        };
        auto wrapper = app::makeLocalAgentVpnAgentForClient(
            {.profileId = "fixture", .deviceId = "device", .manifestVersion = 1U}, std::move(client), settings);
        wrapper->enableKillSwitch();
        const failover::Candidate candidate{.id = "candidate", .protocol = "wireguard"};
        auto* multi = dynamic_cast<failover::IMultiTunnelAgent*>(wrapper.get());
        const auto error = prepare ? multi->prepare(candidate).errorCode : wrapper->connect(candidate).errorCode;
        expect(error.empty() && observed->connects == 2U && observed->policies.size() == 1U &&
            observed->retained == agent::SplitTunnelPolicy{},
            "startup acknowledgement cached stale authority across a service/policy change");
    }
}

void changedIntentDuringOffAcknowledgementStopsPrimaryRetry()
{
    for (const bool prepare : {false, true}) {
        auto client = std::make_unique<Client>();
        auto* observed = client.get();
        observed->retained = {.mode = agent::SplitTunnelMode::Include, .domains = {"example.test"}};
        auto settings = std::make_shared<app::SplitTunnelSettings>();
        settings->set({}, {}, true);
        observed->onPolicy = [&] { settings->set({}, "admission", false); };
        auto wrapper = app::makeLocalAgentVpnAgentForClient(
            {.profileId = "fixture", .deviceId = "device", .manifestVersion = 1U}, std::move(client), settings);
        wrapper->enableKillSwitch();
        const failover::Candidate candidate{.id = "candidate", .protocol = "wireguard"};
        auto* multi = dynamic_cast<failover::IMultiTunnelAgent*>(wrapper.get());
        const auto error = prepare ? multi->prepare(candidate).errorCode : wrapper->connect(candidate).errorCode;
        expect(error == "split_policy_invalid" && observed->connects == 1U && observed->policies.size() == 1U,
            "changed intent during Off acknowledgement admitted the old Off primary snapshot");
    }
}

void cancelDuringTypedRecoveryPreventsAnotherPrimaryAdmission()
{
    for (const bool prepare : {false, true}) {
        for (const bool duringOff : {false, true}) {
            auto client = std::make_unique<Client>();
            auto* observed = client.get();
            observed->retained = {.mode = agent::SplitTunnelMode::Include, .domains = {"example.test"}};
            auto settings = std::make_shared<app::SplitTunnelSettings>();
            settings->set({}, {}, true);
            auto wrapper = app::makeLocalAgentVpnAgentForClient(
                {.profileId = "fixture", .deviceId = "device", .manifestVersion = 1U}, std::move(client), settings);
            auto* control = dynamic_cast<agent::ILocalAgentSessionControl*>(wrapper.get());
            expect(control != nullptr, "production wrapper lost session cancellation interface");
            if (duringOff) observed->onPolicy = [&] { control->cancelPendingConnect(); };
            else observed->onConnect = [&] { control->cancelPendingConnect(); };
            wrapper->enableKillSwitch();
            const failover::Candidate candidate{.id = "candidate", .protocol = "wireguard"};
            auto* multi = dynamic_cast<failover::IMultiTunnelAgent*>(wrapper.get());
            const auto error = prepare ? multi->prepare(candidate).errorCode : wrapper->connect(candidate).errorCode;
            expect(error == "cancelled" && observed->connects == 1U && observed->policies.size() == (duringOff ? 1U : 0U),
                "cancelled typed recovery admitted Off or another primary Connect after Stop");
        }
    }
}

void freshEnabledSiteExclusionsUseExplicitAdmission()
{
    auto client = std::make_shared<Client>();
    auto admit = app::makeSplitTunnelPolicyAdmission(client);
    const agent::SplitTunnelPolicy policy{.mode = agent::SplitTunnelMode::Exclude,
        .prefixes = {{0x08080808U, 32U}}};
    expect(admit(policy).succeeded() && client->policies == std::vector<agent::SplitTunnelPolicy>{policy},
        "fresh enabled site exclusions were acknowledged locally without startup SetPolicy");
}

void invalidSavedPolicyStopsEveryConnectPath()
{
    auto client = std::make_unique<Client>();
    const auto* observed = client.get();
    auto settings = std::make_shared<app::SplitTunnelSettings>();
    settings->set({}, "corrupt");
    auto wrapper = app::makeLocalAgentVpnAgentForClient(
        {.profileId = "fixture", .deviceId = "device", .manifestVersion = 1U}, std::move(client), settings);
    auto* multi = dynamic_cast<failover::IMultiTunnelAgent*>(wrapper.get());
    expect(multi != nullptr, "production wrapper lost multi-tunnel interface");
    expect(wrapper->connect({}).errorCode == "split_policy_invalid", "Connect ignored invalid saved policy");
    expect(multi->prepare({}).errorCode == "split_policy_invalid", "Prepare ignored invalid saved policy");
    expect(multi->prepareStandby({}).errorCode == "split_policy_invalid",
        "PrepareStandby ignored invalid saved policy");
    expect(observed->calls == 0U, "invalid saved policy touched the service");
}

void ambiguousAdmissionRetainsExplicitReleasePath()
{
    auto client = std::make_shared<Client>();
    auto admit = app::makeSplitTunnelPolicyAdmission(client);
    client->nextError = agent::LocalAgentError::Unavailable;
    expect(!admit({.mode = agent::SplitTunnelMode::Include, .domains = {"example.test"}}).succeeded(),
        "lost Include response was acknowledged");
    client->nextError = agent::LocalAgentError::None;
    expect(admit({}).succeeded() && client->calls == 2U &&
        client->policies.back().mode == agent::SplitTunnelMode::Off,
        "ambiguous Include lost explicit Off repair path");
}
void applicationsUseExplicitAdmissionAndKeepSiteExclusionsOnDisable()
{
    auto client = std::make_shared<Client>();
    auto admit = app::makeSplitTunnelPolicyAdmission(client);
    const agent::SplitTunnelPolicy applications{.mode = agent::SplitTunnelMode::Exclude,
        .prefixes = {{0x08080800U, 24U}}, .applicationsMode = agent::SplitTunnelMode::Exclude,
        .executables = {"C:\\Apps\\browser.exe"}};
    expect(admit(applications).succeeded() && client->policies.back() == applications,
        "application exclusions bypassed explicit service admission");
    auto refreshed = applications;
    refreshed.prefixes = {{0x09090900U, 24U}};
    expect(admit(refreshed).succeeded() && client->policies.back() == refreshed,
        "application policy rejected an explicit site address refresh");
    const agent::SplitTunnelPolicy sites{.mode = agent::SplitTunnelMode::Exclude, .prefixes = refreshed.prefixes};
    expect(admit(sites).succeeded() && client->policies.back() == sites,
        "disabling app routing dropped active site exclusions");
    auto ambiguous = app::makeSplitTunnelPolicyAdmission(client);
    client->nextError = agent::LocalAgentError::Unavailable;
    expect(!ambiguous(applications).succeeded(), "lost app admission reply was acknowledged");
    client->nextError = agent::LocalAgentError::None;
    expect(ambiguous({}).succeeded() && client->policies.back().mode == agent::SplitTunnelMode::Off,
        "ambiguous application admission lost explicit Off repair");
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"production factory forwards authority to every primary path", productionFactoryForwardsAuthorityToEveryPrimaryPath},
        {"disconnected admission retains until explicit Off", disconnectedAdmissionRetainsUntilExplicitOff},
        {"unsupported agent never becomes admitted", unsupportedAgentNeverBecomesAdmitted},
        {"invalid saved policy stops every Connect path", invalidSavedPolicyStopsEveryConnectPath},
        {"ambiguous admission retains explicit release", ambiguousAdmissionRetainsExplicitReleasePath},
        {"applications explicitly admit and keep sites on disable", applicationsUseExplicitAdmissionAndKeepSiteExclusionsOnDisable},
        {"no-intent Connect reconciles retained policy", noIntentConnectReconcilesRetainedPolicyBeforeBinding},
        {"failed no-intent repair can retry", failedNoIntentRepairStopsAllConnectPathsAndCanRetry},
        {"empty policy without no-intent authority never auto-releases", emptyPolicyWithoutNoIntentAuthorityNeverAutoReleases},
        {"generic Connect refusal never authorizes Off or retry", genericConnectRefusalNeverAuthorizesOffOrPrimaryRetry},
        {"already-Off primary skips preflight and prepare shares recovery", alreadyOffPrimarySkipsPreflightAndPrepareRecoversLikeDirectConnect},
        {"typed recovery stays bounded and revalidates current intent", typedRecoveryIsBoundedAndRevalidatesCurrentIntent},
        {"current service policy is checked after restart or another process edit", currentServicePolicyIsCheckedAfterRestartOrOtherProcessChange},
        {"changed intent during Off acknowledgement stops primary retry", changedIntentDuringOffAcknowledgementStopsPrimaryRetry},
        {"cancel during typed recovery prevents another primary admission", cancelDuringTypedRecoveryPreventsAnotherPrimaryAdmission},
        {"fresh enabled site exclusions use explicit startup admission", freshEnabledSiteExclusionsUseExplicitAdmission},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " inverse policy admission tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
