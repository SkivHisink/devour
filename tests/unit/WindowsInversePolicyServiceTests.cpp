#include "agent/windows/WindowsInversePolicyService.h"
#include "agent/windows/WindowsNamedPipeBudget.h"

#include <nlohmann/json.hpp>

#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace devour::agent {
class DiagnosticActorTestFixture {
public:
    static AuthenticatedDiagnosticActor make(const std::uint8_t principal,
        const std::shared_ptr<const IDiagnosticActorLifetime>& lifetime, const std::uint64_t epoch = 1U)
    {
        AuthenticatedDiagnosticActor::OwnerKey owner{}, user{}, logon{};
        owner[0] = 9U; user[0] = principal; logon[0] = 3U;
        return AuthenticatedDiagnosticActor(owner, epoch, lifetime, user, logon);
    }
};
}

namespace {
using namespace devour::agent;
void expect(const bool value, const char* text) { if (!value) throw std::runtime_error(text); }
class Lifetime final : public IDiagnosticActorLifetime {
public:
    bool available{true};
    bool alive() const noexcept override { return available; }
};
class State final : public IWindowsInversePolicyState {
public:
    WindowsInversePolicyLoad current{WindowsInversePolicyLoadStatus::Missing, {}};
    bool writeAllowed{true}; unsigned writes{0U};
    bool failReadbackOnce{false};
    std::function<void()> onSave;
    WindowsInversePolicyLoad load() override { return current; }
    bool save(const WindowsInversePolicyRecord& record) override
    {
        ++writes;
        if (onSave) onSave();
        if (!writeAllowed) return false;
        current = {WindowsInversePolicyLoadStatus::Loaded, record};
        return !std::exchange(failReadbackOnce, false);
    }
};
WireGuardIpPrefix address(const std::uint8_t last = 8U)
{ return {{WireGuardAddressFamily::Ipv4, {8U, 8U, 8U, last}}, 32U}; }
WireGuardIpPrefix ipv6()
{ return {{WireGuardAddressFamily::Ipv6, {0x26U, 0x06U, 0x47U, 0x00U, 0x47U, 0x00U, 0U, 0U,
    0U, 0U, 0U, 0U, 0U, 0U, 0x11U, 0x11U}}, 128U}; }
SplitTunnelPolicy include()
{ return {.mode = SplitTunnelMode::Include, .prefixes = {{0x08080800U, 24U}}, .domains = {"example.test"}}; }
SplitTunnelPolicy applications(const SplitTunnelMode mode)
{
    SplitTunnelPolicy policy{.mode = mode};
    policy.applicationsMode = mode;
    policy.executables = {"C:\\Programs\\Browser\\browser.exe", "D:\\Apps\\Player\\player.exe"};
    return policy;
}

struct Fixture {
    std::shared_ptr<SplitTunnelPolicyStore> policy = std::make_shared<SplitTunnelPolicyStore>();
    std::shared_ptr<State> state = std::make_shared<State>();
    std::shared_ptr<Lifetime> lifetime = std::make_shared<Lifetime>();
    AuthenticatedDiagnosticActor actor = DiagnosticActorTestFixture::make(1U, lifetime);
    bool applicationsAllowed{true}, protectAllowed{true}, dnsAllowed{true}, orphanFree{true}, modeChangeAllowed{true};
    bool dormant{false}, dormantStageAllowed{true}, dnsConnected{true}, dnsPathPresent{false};
    unsigned applicationCalls{0U}, protects{0U}, dnsCalls{0U};
    unsigned dormantCalls{0U};
    SplitTunnelPolicy stagedApplications;
    SplitTunnelPolicy stagedDormantPolicy;
    SplitTunnelPolicy configuredDnsPolicy;
    std::vector<WireGuardIpPrefix> protectedPrefixes;
    std::vector<std::string> operations;
    std::function<void()> onApplications, onProtect, onDns;
    std::unique_ptr<WindowsInversePolicyService> service;
    Fixture()
    {
        service = std::make_unique<WindowsInversePolicyService>(policy, state, WindowsInversePolicyOperations{
            .configureApplications = [this](const auto& selected) {
                ++applicationCalls; operations.push_back("applications");
                if (onApplications) onApplications();
                if (!applicationsAllowed) return false;
                stagedApplications = selected; return true;
            },
            .protect = [this](const auto& prefixes) {
                operations.push_back("protect");
                ++protects; if (onProtect) onProtect();
                if (!protectAllowed) return false;
                protectedPrefixes = prefixes; return true;
            },
            .configureDns = [this](const auto& selected) {
                configuredDnsPolicy = selected;
                if (dnsAllowed) dnsPathPresent = selected.mode != SplitTunnelMode::Off && !selected.domains.empty();
                operations.push_back("dns"); ++dnsCalls; if (onDns) onDns(); return dnsAllowed;
            },
            .dnsConnectionAvailable = [this] { return dnsConnected; },
            .noOrphanDns = [this] { return orphanFree; },
            .modeChangeAllowed = [this] { return modeChangeAllowed; },
            .dormantStagingAllowed = [this] { return dormant; },
            .stageDormantPolicy = [this](const auto& selected, const auto&) {
                ++dormantCalls;
                if (!dormantStageAllowed) return false;
                stagedDormantPolicy = selected; return true;
            },
        });
    }
};

void liveRoutingPolicyCommitsOnlyAfterDataplaneAndRetainsOldAuthorityOnFailure()
{
    Fixture f;
    expect(f.service->restore(), "restore fixture");
    expect(f.policy->bindConnection({}, f.actor.principalKey(), f.actor.authorizationEpoch()), "bind active owner");
    f.modeChangeAllowed = false;
    const SplitTunnelPolicy on{.routingRulesEnabled = true,
        .routingRules = {{.action = RoutingRuleAction::Block, .ips = {"192.168.77.66"}}}};
    auto dataplane = f.policy->snapshot();
    auto reserve = dataplane;
    bool failStage = false;
    const WindowsInversePolicyService::LiveRoutingRulesApply apply = [&](const auto& old, const auto& next, const auto& commit) {
        expect(dataplane == old && reserve == old && f.policy->snapshot() == old,
            "authority or reserve advanced before the new dataplane");
        if (failStage) return LocalAgentError::RoutingRulesApplyFailed;
        dataplane = next;
        reserve = next;
        if (commit()) return LocalAgentError::None;
        dataplane = old;
        reserve = old;
        return LocalAgentError::RoutingRulesApplyFailed;
    };
    const auto verify = [&](const auto& expected) {
        expect(dataplane == expected && reserve == expected &&
            f.policy->matchesConnection(expected, f.actor.principalKey(), f.actor.authorizationEpoch()) &&
            f.service->snapshot().policy == expected && f.state->current.record.policy == expected,
            "live routing authority, primary and reserve disagree");
    };
    expect(f.service->apply(f.actor, on, true, apply) == LocalAgentError::None, "enable live rules");
    verify(on);
    auto reordered = on;
    reordered.routingRules.insert(reordered.routingRules.begin(), {.action = RoutingRuleAction::Direct,
        .ips = {"192.168.77.0/24"}});
    expect(f.service->apply(f.actor, reordered, true, apply) == LocalAgentError::None, "replace ordered rules");
    verify(reordered);
    failStage = true;
    expect(f.service->apply(f.actor, on, true, apply) == LocalAgentError::RoutingRulesApplyFailed, "typed stage failure");
    verify(reordered);
    failStage = false;
    f.state->writeAllowed = false;
    expect(f.service->apply(f.actor, {}, true, apply) == LocalAgentError::RoutingRulesApplyFailed, "typed durable failure");
    verify(reordered);
    f.state->writeAllowed = true;
    f.state->failReadbackOnce = true;
    expect(f.service->apply(f.actor, {}, true, apply) == LocalAgentError::RoutingRulesApplyFailed,
        "fault after durable replacement must be rolled back");
    verify(reordered);
    const auto foreign = DiagnosticActorTestFixture::make(2U, f.lifetime);
    expect(f.service->apply(foreign, {}, true, apply) == LocalAgentError::Rejected, "foreign owner cannot disable live policy");
    expect(f.service->apply(f.actor, {}, true, apply) == LocalAgentError::None, "disable live rules");
    verify(SplitTunnelPolicy{});
    expect(f.service->apply(f.actor, on, true, apply) == LocalAgentError::None, "re-enable live rules");
    verify(on);
}

void liveApplicationListChangesPreserveSiteAuthority()
{
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        Fixture f;
        auto selected = applications(mode);
        selected.domains = {"example.test"};
        expect(f.service->restore() && f.service->apply(f.actor, selected) == LocalAgentError::None &&
            f.service->learn({address()}) &&
            f.policy->bindConnection(selected, f.actor.principalKey(), f.actor.authorizationEpoch()),
            "admit mixed app and site policy before connection");
        f.modeChangeAllowed = false;
        const auto initial = f.service->snapshot();
        const auto applicationCalls = f.applicationCalls, dnsCalls = f.dnsCalls, protects = f.protects;
        auto dataplane = selected;
        const WindowsInversePolicyService::LiveApplicationPolicyApply apply =
            [&](const auto& previous, const auto& next, const auto& commit, const auto&) {
                expect(dataplane == previous && f.policy->snapshot() == previous &&
                    f.state->current.record.policy == previous, "old authority remains visible until dataplane replacement");
                dataplane = next;
                expect(commit(), "verified live app list commits");
                return LocalAgentError::None;
            };
        const auto verify = [&] {
            auto expected = initial;
            expected.policy = selected;
            expect(f.service->snapshot() == expected && f.state->current.record == expected && dataplane == selected &&
                f.policy->matchesConnection(selected, f.actor.principalKey(), f.actor.authorizationEpoch()),
                "live application policy retains learned answers and binds the exact persisted set");
            expect(f.service->synchronizeDns() && f.dnsCalls == dnsCalls && f.dnsPathPresent &&
                f.protects == protects && f.applicationCalls == applicationCalls,
                "legacy site protection and suffix steering stay in place during an app-only edit");
        };
        selected.executables.emplace_back("C:\\Programs\\Editor\\editor.exe");
        expect(f.service->apply(f.actor, selected, true, {}, apply) == LocalAgentError::None, "add live executable");
        verify();
        selected.executables.clear();
        expect(f.service->apply(f.actor, selected, true, {}, apply) == LocalAgentError::None, "remove last live executable");
        verify();
        const auto writes = f.state->writes;
        expect(f.service->apply(f.actor, selected, true, {}, apply) == LocalAgentError::None && f.state->writes == writes,
            "retry after acknowledgement loss must not reinstall or rewrite policy");
        verify();
    }
}

void liveApplicationListKeepsOrderedRoutingAuthority()
{
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        Fixture f;
        auto current = applications(mode);
        current.routingRulesEnabled = true;
        current.routingFinal = RoutingRuleAction::Direct;
        current.routingRules = {{.action = RoutingRuleAction::Block, .ips = {"203.0.113.8"},
                                 .network = RoutingRuleNetwork::Udp}};
        expect(f.service->restore() && f.service->apply(f.actor, current) == LocalAgentError::None &&
            f.policy->bindConnection(current, f.actor.principalKey(), f.actor.authorizationEpoch()),
            "could not bind combined policy");
        f.modeChangeAllowed = false;
        auto next = current;
        next.executables.push_back("C:\\Programs\\Editor.exe");
        const auto rules = [](const auto&, const auto&, const auto&) -> std::optional<LocalAgentError> {
            expect(false, "app-only edit entered destination-rule publication");
            return LocalAgentError::Rejected;
        };
        const auto apps = [&](const auto& previous, const auto& candidate, const auto& commit, const auto&) {
            expect(previous == current && candidate == next && commit(), "combined live app policy was not committed");
            return LocalAgentError::None;
        };
        expect(f.service->apply(f.actor, next, true, rules, apps) == LocalAgentError::None &&
            f.state->current.record.policy == next &&
            f.policy->matchesConnection(next, f.actor.principalKey(), f.actor.authorizationEpoch()),
            "live app edit lost ordered routing authority");
        const auto encoded = encodeWindowsInversePolicyRecord(f.state->current.record);
        expect(encoded && decodeWindowsInversePolicyRecord(*encoded) == f.state->current.record,
            "persisted combined routing policy did not round-trip");
    }
}

void liveApplicationPolicyRequiresExactConnectionOwnership()
{
    Fixture f;
    const auto selected = applications(SplitTunnelMode::Include);
    expect(f.service->restore() && f.service->apply(f.actor, selected) == LocalAgentError::None,
        "admit app policy before connection");
    f.modeChangeAllowed = false;
    auto next = selected;
    next.executables.pop_back();
    unsigned calls = 0U;
    const WindowsInversePolicyService::LiveApplicationPolicyApply apply =
        [&](const auto&, const auto&, const auto&, const auto&) { ++calls; return LocalAgentError::None; };
    expect(f.service->apply(f.actor, next, true, {}, apply) == LocalAgentError::Rejected, "unbound edit is refused");
    expect(f.policy->bindConnection(selected, f.actor.principalKey(), f.actor.authorizationEpoch()), "bind active owner");
    const auto foreign = DiagnosticActorTestFixture::make(2U, f.lifetime);
    const auto otherEpoch = DiagnosticActorTestFixture::make(1U, f.lifetime, 2U);
    expect(f.service->apply(foreign, next, true, {}, apply) == LocalAgentError::Rejected &&
        f.service->apply(otherEpoch, next, true, {}, apply) == LocalAgentError::Rejected &&
        f.service->apply({}, next, true, {}, apply) == LocalAgentError::AuthenticationRequired,
        "live edit requires the authenticated bound principal and epoch");
    expect(f.service->apply(f.actor, next, false, {}, apply) == LocalAgentError::Rejected &&
        f.service->apply(f.actor, next) == LocalAgentError::Rejected &&
        f.service->apply(f.actor, {}, true, {}, apply) == LocalAgentError::Rejected,
        "Connect replay, unsupported live edit and turning off the mode remain refused");
    next.domains = {"example.test"};
    expect(f.service->apply(f.actor, next, true, {}, apply) == LocalAgentError::Rejected && calls == 0U,
        "app-list admission cannot change other selectors");
}

void liveApplicationPolicyRestoresExactAuthorityAfterCommitFaults()
{
    enum class Fault { Stage, Save, Readback, ActorExited, Stopped, Rebound, Restore, FinalPublication, Deadline };
    for (const auto fault : {Fault::Stage, Fault::Save, Fault::Readback, Fault::ActorExited,
            Fault::Stopped, Fault::Rebound, Fault::Restore, Fault::FinalPublication, Fault::Deadline}) {
        Fixture f;
        const auto selected = applications(SplitTunnelMode::Include);
        expect(f.service->restore() && f.service->apply(f.actor, selected) == LocalAgentError::None &&
            f.policy->bindConnection(selected, f.actor.principalKey(), f.actor.authorizationEpoch()),
            "bind live app policy");
        f.modeChangeAllowed = false;
        const auto previousRecord = f.service->snapshot();
        const auto previousWrites = f.state->writes;
        auto next = selected;
        next.executables.pop_back();
        auto dataplane = selected;
        const auto otherEpoch = f.actor.authorizationEpoch() + 1U;
        f.state->writeAllowed = fault != Fault::Save;
        f.state->failReadbackOnce = fault == Fault::Readback || fault == Fault::Restore;
        std::optional<LocalAgentResponseDeadlineScope> expiredResponse;
        f.state->onSave = [&] {
            if (fault == Fault::ActorExited) f.lifetime->available = false;
            if (fault == Fault::Stopped) f.dormant = true;
            if (fault == Fault::Deadline && !expiredResponse) expiredResponse.emplace(std::chrono::steady_clock::now());
            if (fault == Fault::Rebound)
                expect(f.policy->bindConnection(selected, f.actor.principalKey(), otherEpoch), "inject a newer connection binding");
            if (fault == Fault::Restore && f.state->writes > previousWrites + 1U) f.state->writeAllowed = false;
        };
        const WindowsInversePolicyService::LiveApplicationPolicyApply apply =
            [&](const auto& previous, const auto& replacement, const auto& commit, const auto& rollbackAuthority) {
                if (fault == Fault::Stage) return LocalAgentError::RoutingRulesApplyFailed;
                dataplane = replacement;
                if (fault == Fault::FinalPublication) {
                    expect(commit() && f.state->current.record.policy == replacement &&
                        f.policy->matchesConnection(replacement, f.actor.principalKey(), f.actor.authorizationEpoch()),
                        "final publication receives verified durable authority");
                    f.state->failReadbackOnce = true;
                    expect(rollbackAuthority() && rollbackAuthority(), "failed publication restores verified prior authority");
                } else {
                    expect(!commit(), "authority commit must refuse injected fault");
                }
                dataplane = previous;
                return LocalAgentError::RoutingRulesApplyFailed;
            };
        const auto expectedError = fault == Fault::Restore
            ? LocalAgentError::RoutingRulesRollbackFailed : LocalAgentError::RoutingRulesApplyFailed;
        expect(f.service->apply(f.actor, next, true, {}, apply) == expectedError,
            "live app policy reports a stable transaction error");
        expect(dataplane == selected && f.service->snapshot() == previousRecord &&
            f.policy->matchesConnection(selected, f.actor.principalKey(),
                fault == Fault::Rebound ? otherEpoch : f.actor.authorizationEpoch()),
            "failed live change must preserve the previous in-memory policy and never overwrite a newer binding");
        if (fault == Fault::Restore) {
            expect(!f.service->ready() && f.state->current.record.policy == next,
                "failed durable rollback fails readiness with the actual retained record");
        } else {
            expect(f.service->ready() && f.state->current.record == previousRecord,
                "failed live change restores the exact previous durable record");
        }
    }
}

void codecRejectsInvalidAuthority()
{
    WindowsInversePolicyRecord record;
    record.principal[0] = 7U; record.policy = include(); record.learned = {address(), ipv6()};
    const auto encoded = encodeWindowsInversePolicyRecord(record);
    expect(encoded.has_value(), "record encodes");
    expect(decodeWindowsInversePolicyRecord(*encoded) == record, "dual stack owner roundtrip");
    auto json = nlohmann::json::parse(*encoded);
    json["extra"] = true;
    expect(!decodeWindowsInversePolicyRecord(json.dump()), "unknown authority fields refused");
    json.erase("extra"); json["schema"] = 3U;
    expect(!decodeWindowsInversePolicyRecord(json.dump()), "future schema refused");
    json["schema"] = 2U; json["principal"] = std::string(64U, '0');
    expect(!decodeWindowsInversePolicyRecord(json.dump()), "include owner required");
    json["principal"] = nlohmann::json::parse(*encoded)["principal"]; json["mode"] = 1U;
    expect(!decodeWindowsInversePolicyRecord(json.dump()), "exclude cannot retain learned inverse addresses");
    record.learned.push_back(address());
    expect(!encodeWindowsInversePolicyRecord(record), "duplicate learned host rejected");
    record.learned = {{{WireGuardAddressFamily::Ipv4, {127U, 0U, 0U, 1U}}, 32U}};
    expect(!encodeWindowsInversePolicyRecord(record), "DNS loopback refused");
    record.learned = {address()}; record.learned[0].prefixLength = 24U;
    expect(!encodeWindowsInversePolicyRecord(record), "learned CIDR refused");
    record.policy = {}; record.learned.clear();
    expect(encodeWindowsInversePolicyRecord(record).has_value(), "off tombstone retains release owner");
    expect(!decodeWindowsInversePolicyRecord(std::string(MaximumWindowsInversePolicyBytes + 1U, 'x')), "oversize refused");
    expect(!decodeWindowsInversePolicyRecord("{}"), "incomplete state refused");
}

void applicationCodecIsStrictAndReadsLegacySites()
{
    WindowsInversePolicyRecord record;
    record.principal[0] = 7U;
    record.policy = applications(SplitTunnelMode::Include);
    record.policy.domains = {"example.test"};
    record.learned = {address(), ipv6()};
    const auto encoded = encodeWindowsInversePolicyRecord(record);
    expect(encoded && decodeWindowsInversePolicyRecord(*encoded) == record,
        "schema-two site OR executable authority lost selectors");
    const auto value = nlohmann::json::parse(*encoded);
    expect(value["schema"] == 2U && value.size() == 9U &&
        value["applications_mode"] == static_cast<unsigned>(SplitTunnelMode::Include),
        "application record did not use exact schema two");
    auto malformed = value;
    malformed.erase("executables");
    expect(!decodeWindowsInversePolicyRecord(malformed.dump()), "missing executables accepted");
    malformed = value; malformed["applications_mode"] = 3U;
    expect(!decodeWindowsInversePolicyRecord(malformed.dump()), "unknown application direction accepted");
    malformed = value; malformed["applications_mode"] = static_cast<unsigned>(SplitTunnelMode::Exclude);
    expect(!decodeWindowsInversePolicyRecord(malformed.dump()), "opposite program and site directions accepted");
    malformed = value; malformed["executables"] = nlohmann::json::array({"relative.exe"});
    expect(!decodeWindowsInversePolicyRecord(malformed.dump()), "relative executable authority accepted");
    malformed = value; malformed["executables"] = nlohmann::json::array({42U});
    expect(!decodeWindowsInversePolicyRecord(malformed.dump()), "non-string executable authority accepted");
    malformed = value; malformed["schema"] = 1U;
    expect(!decodeWindowsInversePolicyRecord(malformed.dump()), "schema one adopted unknown app selectors");

    record.policy = include();
    const auto siteOnly = encodeWindowsInversePolicyRecord(record);
    auto legacy = nlohmann::json::parse(*siteOnly);
    legacy["schema"] = 1U; legacy.erase("applications_mode"); legacy.erase("executables");
    expect(decodeWindowsInversePolicyRecord(legacy.dump()) == record,
        "deployed schema-one inverse sites stopped restoring");
    record.policy = applications(SplitTunnelMode::Exclude); record.learned.clear();
    const auto bypass = encodeWindowsInversePolicyRecord(record);
    expect(bypass && decodeWindowsInversePolicyRecord(*bypass) == record,
        "schema-two excluded executable owner lost its durable authority");
    record.policy = {.mode = SplitTunnelMode::Exclude, .prefixes = {{0x08080800U, 24U}}};
    expect(encodeWindowsInversePolicyRecord(record).has_value(),
        "disabling applications could not retain an ordinary excluded-site policy");
}

void routingRulesCodecRetainsTransportAndBlockAuthority()
{
    WindowsInversePolicyRecord record;
    record.principal[0] = 7U;
    record.policy.routingRulesEnabled = true;
    record.policy.routingRules = {
        {.action = RoutingRuleAction::Block, .ips = {"203.0.113.17"}, .network = RoutingRuleNetwork::Tcp},
        {.action = RoutingRuleAction::Proxy, .domains = {"full:example.test"}, .network = RoutingRuleNetwork::Udp},
        {.action = RoutingRuleAction::Block, .ips = {"2001:db8::/32"}},
    };
    const auto encoded = encodeWindowsInversePolicyRecord(record);
    expect(encoded && decodeWindowsInversePolicyRecord(*encoded) == record,
        "retained routing rules lost their Block action or transport network");
    const auto json = nlohmann::json::parse(*encoded);
    expect(json["routing_rules"][1][2].size() == 3U, "legacy Any record shape changed");
    auto legacy = json;
    legacy["routing_rules"][1][0].erase(3U);
    legacy["routing_rules"][1][1].erase(3U);
    auto expectedLegacy = record;
    expectedLegacy.policy.routingRules[0].network = RoutingRuleNetwork::Any;
    expectedLegacy.policy.routingRules[1].network = RoutingRuleNetwork::Any;
    expect(decodeWindowsInversePolicyRecord(legacy.dump()) == expectedLegacy,
        "older routing record did not default to Any");
    auto malformed = json;
    malformed["routing_rules"][1][0][3] = 3U;
    expect(!decodeWindowsInversePolicyRecord(malformed.dump()), "unknown network restored as authority");
    malformed["routing_rules"][1][0][3] = "tcp";
    expect(!decodeWindowsInversePolicyRecord(malformed.dump()), "non-integer network restored as authority");
}

void routingRulesRecordHonorsLargeRuleAndMatcherBoundaries()
{
    WindowsInversePolicyRecord record;
    record.principal[0] = 7U;
    record.policy.routingRulesEnabled = true;
    auto& rules = record.policy.routingRules;
    const RoutingRule single{.action = RoutingRuleAction::Block, .ips = {"203.0.113.17"}};
    rules.assign(MaximumRoutingRules, single);
    const auto countBoundary = encodeWindowsInversePolicyRecord(record);
    expect(countBoundary && decodeWindowsInversePolicyRecord(*countBoundary) == record, "rule count boundary roundtrip");
    auto ruleOverflow = nlohmann::json::parse(*countBoundary);
    const auto singleJson = ruleOverflow["routing_rules"][1][0];
    ruleOverflow["routing_rules"][1].push_back(singleJson);
    rules.push_back(single);
    expect(!encodeWindowsInversePolicyRecord(record) && !decodeWindowsInversePolicyRecord(ruleOverflow.dump()),
        "rule count boundary refuses one more");

    // Backslashes exercise JSON expansion near the largest possible record.
    RoutingRule large{.action = RoutingRuleAction::Block};
    for (std::size_t index = 0U; index < MaximumRoutingRuleMatchers; ++index) {
        const auto suffix = std::to_string(100000U + index);
        const auto escapes = (MaximumRoutingMatcherBytes - 7U - suffix.size()) & ~std::size_t{1U};
        large.domains.push_back("regexp:" + std::string(escapes, '\\') + suffix);
    }
    rules.assign(1U, large);
    const auto perRuleBoundary = encodeWindowsInversePolicyRecord(record);
    expect(perRuleBoundary && decodeWindowsInversePolicyRecord(*perRuleBoundary) == record,
        "escaped per-rule matcher boundary roundtrip");
    auto matcherOverflow = nlohmann::json::parse(*perRuleBoundary);
    matcherOverflow["routing_rules"][1][0][1].push_back("domain:overflow.test");
    rules.front().domains.emplace_back("domain:overflow.test");
    expect(!encodeWindowsInversePolicyRecord(record) && !decodeWindowsInversePolicyRecord(matcherOverflow.dump()),
        "per-rule matcher boundary refuses one more distinct matcher");

    rules.assign(MaximumRoutingMatchersTotal / MaximumRoutingRuleMatchers, large);
    const auto remainder = MaximumRoutingMatchersTotal % MaximumRoutingRuleMatchers;
    if (remainder != 0U) {
        auto tail = large;
        tail.domains.resize(remainder);
        rules.push_back(std::move(tail));
    }
    const auto totalBoundary = encodeWindowsInversePolicyRecord(record);
    expect(totalBoundary && decodeWindowsInversePolicyRecord(*totalBoundary) == record,
        "escaped total matcher boundary roundtrip");
    auto totalOverflow = nlohmann::json::parse(*totalBoundary);
    totalOverflow["routing_rules"][1].push_back(singleJson);
    rules.push_back(single);
    expect(!encodeWindowsInversePolicyRecord(record) && !decodeWindowsInversePolicyRecord(totalOverflow.dump()),
        "total matcher boundary refuses one more distinct matcher");
}

void applicationOnlyPoliciesStageBeforeAtomicGuardAndDns()
{
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        Fixture f;
        const auto selected = applications(mode);
        expect(f.service->restore(), "fresh application restore");
        expect(f.service->apply(f.actor, selected, false) == LocalAgentError::Rejected && f.state->writes == 0U,
            "Connect enabled executable protection without explicit policy admission");
        f.onApplications = [&] {
            expect(f.state->current.record.policy == selected && f.policy->snapshot() == selected,
                "application identities staged before durable authority and selector publication");
        };
        f.onProtect = [&] {
            expect(f.stagedApplications == selected, "combined guard published without exact staged executable identities");
        };
        f.onDns = [&] { expect(f.protects == 1U, "DNS exposed before atomic application guard"); };
        expect(f.service->apply(f.actor, selected) == LocalAgentError::None && f.service->ready(),
            "application-only selection was not ready while VPN was disconnected");
        expect(f.operations == std::vector<std::string>{"applications", "protect", "dns"} &&
            f.protectedPrefixes.empty() && f.stagedApplications == selected,
            "application-only selection invented destination defaults or missed actual app policy");
        const auto calls = f.applicationCalls;
        expect(f.service->apply(f.actor, selected, false) == LocalAgentError::None &&
            f.applicationCalls == calls + 1U && f.state->current.record.policy == selected,
            "Connect failed to refresh already admitted executable paths without replacing their authority");
        expect(f.service->apply(f.actor, {}, false) == LocalAgentError::Rejected,
            "old client implicit Off released application protection");
        expect(f.service->apply(DiagnosticActorTestFixture::make(2U, f.lifetime), {}) == LocalAgentError::Rejected,
            "foreign GUI released application owner");
    }
}

void applicationFailuresRetainRecoverableAuthorityAndOldGuard()
{
    Fixture f;
    const auto selected = applications(SplitTunnelMode::Include);
    expect(f.service->restore(), "restore");
    f.applicationsAllowed = false;
    expect(f.service->apply(f.actor, selected) == LocalAgentError::Unavailable && !f.service->ready() &&
        f.state->current.record.policy == selected && f.protects == 0U && f.dnsCalls == 0U,
        "failed executable staging acknowledged policy or outran old guard");
    f.applicationsAllowed = true; f.protectAllowed = false;
    expect(!f.service->restore() && !f.service->ready() && f.dnsCalls == 0U,
        "failed combined guard enabled DNS or reported ready");
    f.protectAllowed = true;
    expect(f.service->restore() && f.service->ready() && f.stagedApplications == selected,
        "same durable executable authority could not recover after staging/native retry");
    f.operations.clear(); f.applicationsAllowed = false;
    const auto protects = f.protects;
    expect(f.service->apply(f.actor, {}) == LocalAgentError::Unavailable &&
        f.operations == std::vector<std::string>{"dns", "applications"} &&
        f.protects == protects && f.policy->snapshot() == selected,
        "failed explicit Off staging released previous executable or site guard");
    f.applicationsAllowed = true; f.operations.clear();
    expect(f.service->apply(f.actor, {}) == LocalAgentError::None && !f.service->ready() &&
        f.operations == std::vector<std::string>{"dns"} && f.protects == protects,
        "durable Off did not retry DNS cleanup independently of retained application guard debt");
    f.operations.clear();
    expect(f.service->restore() && f.service->ready() &&
        f.operations == std::vector<std::string>{"dns", "applications", "protect"} &&
        f.stagedApplications == SplitTunnelPolicy{} && f.policy->snapshot() == SplitTunnelPolicy{},
        "explicit owner Off did not disarm DNS then atomically release applications and sites");
}

void applicationOwnerSurvivesGuiAndServiceRestart()
{
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        Fixture previous;
        const auto selected = applications(mode);
        expect(previous.service->restore() &&
            previous.service->apply(previous.actor, selected) == LocalAgentError::None, "admit executable owner");
        previous.lifetime->available = false;
        Fixture restarted;
        restarted.state->current = previous.state->current;
        expect(restarted.service->restore() && restarted.service->ready() &&
            restarted.stagedApplications == selected && restarted.state->writes == 0U,
            "service restart lost or rewrote retained executable authority");
        expect(restarted.service->apply(DiagnosticActorTestFixture::make(2U, restarted.lifetime), {}) ==
            LocalAgentError::Rejected && restarted.service->apply(restarted.actor, {}, false) == LocalAgentError::Rejected,
            "restart allowed foreign or implicit executable release");
        expect(restarted.service->apply(restarted.actor, {}) == LocalAgentError::None,
            "same owner after GUI restart could not explicitly release program protection");
        expect(restarted.service->apply(restarted.actor, selected, false) == LocalAgentError::Rejected,
            "old Connect replay re-enabled application policy after explicit Off");
    }
}

void applicationCapabilityRequiresNativeStagingAndDisconnectedEdits()
{
    auto policy = std::make_shared<SplitTunnelPolicyStore>();
    auto state = std::make_shared<State>();
    auto lifetime = std::make_shared<Lifetime>();
    const auto actor = DiagnosticActorTestFixture::make(1U, lifetime);
    unsigned protects = 0U, dnsCalls = 0U;
    WindowsInversePolicyService legacy(policy, state, {
        .protect = [&](const auto&) { ++protects; return true; },
        .configureDns = [&](const auto&) { ++dnsCalls; return true; },
        .noOrphanDns = [] { return true; },
    });
    expect(legacy.restore() && legacy.apply(actor, applications(SplitTunnelMode::Include)) ==
        LocalAgentError::Unavailable && protects == 0U && dnsCalls == 0U && !legacy.ready(),
        "site-only native composition admitted executable selection");
    Fixture f;
    auto selected = applications(SplitTunnelMode::Include);
    expect(f.service->restore() && f.service->apply(f.actor, selected) == LocalAgentError::None,
        "app edit fixture");
    f.modeChangeAllowed = false;
    selected.executables = {"D:\\Apps\\Another\\another.exe"};
    const auto writes = f.state->writes, calls = f.applicationCalls;
    expect(f.service->apply(f.actor, selected) == LocalAgentError::Rejected &&
        f.state->writes == writes && f.applicationCalls == calls,
        "connected executable edit rewrote durable identities or native protection");
    selected = applications(SplitTunnelMode::Exclude);
    expect(f.service->apply(f.actor, selected) == LocalAgentError::Rejected && f.state->writes == writes,
        "connected application direction change became a durable policy");
}

void privateTunnelDnsAnswersRemainSelectedAndDurable()
{
    Fixture fixture;
    const std::vector<WireGuardIpPrefix> privateHosts{
        {{WireGuardAddressFamily::Ipv4, {10U, 20U, 30U, 40U}}, 32U},
        {{WireGuardAddressFamily::Ipv6, {0xfdU, 0x12U, 0U, 0U, 0U, 0U, 0U, 0U,
            0U, 0U, 0U, 0U, 0U, 0U, 0U, 2U}}, 128U}};
    expect(fixture.service->restore() && fixture.service->apply(fixture.actor, include()) == LocalAgentError::None &&
        fixture.service->learn(privateHosts), "valid private/ULA tunnel DNS answers were refused");
    const auto encoded = encodeWindowsInversePolicyRecord(fixture.state->current.record);
    const auto restored = encoded ? decodeWindowsInversePolicyRecord(*encoded) : std::nullopt;
    expect(restored && restored->learned == privateHosts && fixture.protectedPrefixes == privateHosts,
        "private DNS answers did not cross persistence and native protection together");
}

void restoreBeforeNetworkAndNoImplicitOff()
{
    Fixture fresh;
    expect(fresh.service->restore(), "fresh restore");
    expect(fresh.protects == 0U && fresh.dnsCalls == 0U, "missing state must not clear persistent guard or NRPT");
    Fixture orphan; orphan.orphanFree = false;
    expect(!orphan.service->restore() && !orphan.service->ready(), "orphan DNS refuses adoption");
    expect(orphan.protects == 0U && orphan.dnsCalls == 0U, "orphan never disarmed implicitly");
    Fixture corrupt; corrupt.state->current.status = WindowsInversePolicyLoadStatus::Refused;
    expect(!corrupt.service->restore(), "unsafe record refuses capability");
    Fixture restored;
    WindowsInversePolicyRecord record; record.principal = restored.actor.principalKey();
    record.policy = include(); record.learned = {address()};
    restored.state->current = {WindowsInversePolicyLoadStatus::Loaded, record};
    restored.onProtect = [&] {
        expect(restored.policy->snapshot() == record.policy, "restored selectors visible before native recovery");
        expect(restored.state->current.record.learned == record.learned, "learned protection recovered durably");
    };
    restored.onDns = [&] { expect(restored.protects == 1U, "guard before DNS steering"); };
    expect(restored.service->restore(), "restored include ready");
    expect(restored.protectedPrefixes == record.learned && restored.state->writes == 0U, "restore never rewrites owner");
    Fixture retry; retry.state->current = {WindowsInversePolicyLoadStatus::Loaded, record};
    retry.protectAllowed = false;
    expect(!retry.service->restore(), "stale native recovery refuses readiness");
    retry.protectAllowed = true;
    expect(retry.service->restore() && retry.service->ready(), "startup restore can retry after native debt cleanup");
}

void ownerAndExplicitRelease()
{
    Fixture f; expect(f.service->restore(), "restore");
    expect(f.service->apply({}, include()) == LocalAgentError::AuthenticationRequired, "unverified actor refused");
    expect(f.service->apply(f.actor, include(), false) == LocalAgentError::Rejected,
        "Connect cannot enable preference without explicit Set");
    expect(f.service->apply(f.actor, include()) == LocalAgentError::None, "include admitted");
    const auto writes = f.state->writes;
    expect(f.service->apply(f.actor, include(), false) == LocalAgentError::None && f.state->writes == writes,
        "Connect binds exact policy without rewriting durable selectors");
    auto stale = include(); stale.domains = {"stale.test"};
    expect(f.service->apply(f.actor, stale, false) == LocalAgentError::Rejected,
        "old Connect replay cannot replace newer explicit policy");
    const auto other = DiagnosticActorTestFixture::make(2U, f.lifetime);
    expect(f.service->apply(other, {}) == LocalAgentError::Rejected, "foreign off refused");
    expect(f.service->apply(other, include()) == LocalAgentError::Rejected, "foreign replacement refused");
    expect(f.service->apply(f.actor, {}, false) == LocalAgentError::Rejected, "implicit Connect Off cannot release retained policy");
    f.modeChangeAllowed = false;
    const auto beforeRefusedOff = f.state->writes;
    expect(f.service->apply(f.actor, {}) == LocalAgentError::Rejected && f.state->writes == beforeRefusedOff &&
        f.service->snapshot().policy.mode == SplitTunnelMode::Include,
        "connected mode change rejects before durable Off or DNS disarm");
    f.modeChangeAllowed = true;
    expect(f.service->apply(f.actor, {.mode = SplitTunnelMode::Exclude, .prefixes = {{0x01010101U, 32U}}}) ==
        LocalAgentError::Rejected, "exclude conflict refused");
    f.lifetime->available = false;
    expect(f.service->apply(f.actor, {}) == LocalAgentError::AuthenticationRequired, "dead app cannot release");
    expect(f.service->snapshot().policy.mode == SplitTunnelMode::Include, "app exit retains inverse authority");
    auto restarted = std::make_shared<Lifetime>();
    const auto samePrincipal = DiagnosticActorTestFixture::make(1U, restarted, 19U);
    expect(f.service->apply(samePrincipal, {}) == LocalAgentError::None, "same principal new app can explicitly release");
    expect(f.state->current.record.policy.mode == SplitTunnelMode::Off, "durable off tombstone");
    expect(f.service->apply(samePrincipal, include(), false) == LocalAgentError::Rejected,
        "old Connect replay after Off cannot re-enable policy");
    expect(f.service->apply(DiagnosticActorTestFixture::make(2U, restarted), include()) == LocalAgentError::None,
        "released policy admits next principal");
}

void dnsNeverEscapesBeforePersistenceAndProtection()
{
    Fixture f; expect(f.service->restore(), "restore");
    expect(f.service->apply(f.actor, include()) == LocalAgentError::None, "include");
    f.onProtect = [&] { expect(f.state->current.record.learned == std::vector{address(), ipv6()},
        "DNS learned addresses persisted before native guard"); };
    expect(f.service->learn({address(), ipv6()}), "dual stack learned DNS answer admitted");
    const auto writes = f.state->writes;
    expect(f.service->learn({address()}), "already learned reprotected without write");
    expect(f.state->writes == writes, "repeat DNS avoids disk churn");
    f.onProtect = {}; f.state->writeAllowed = false;
    expect(!f.service->learn({address(9U)}), "failed persistence withholds answer");
    expect(f.service->snapshot().learned.size() == 2U, "failed save retains previous owner state");
    f.state->writeAllowed = true; f.protectAllowed = false;
    expect(!f.service->learn({address(9U)}), "failed native protection withholds answer");
    expect(f.state->current.record.learned.size() == 3U, "native failure still survives crash");
    f.protectAllowed = true;
    expect(f.service->learn({address(9U)}), "DNS retry safely reprotects durable addresses");
}

void failuresRetainCompleteRecoverablePolicy()
{
    Fixture f; expect(f.service->restore(), "restore");
    f.state->writeAllowed = false;
    expect(f.service->apply(f.actor, include()) == LocalAgentError::Unavailable, "failed save rejects apply");
    expect(f.protects == 0U && f.policy->snapshot().mode == SplitTunnelMode::Off, "failed save never publishes policy");
    f.state->writeAllowed = true; f.dnsAllowed = false;
    expect(f.service->apply(f.actor, include()) == LocalAgentError::Unavailable, "DNS steering failure rejects apply");
    expect(f.policy->snapshot().mode == SplitTunnelMode::Include && !f.service->ready(), "DNS failure keeps selected guard authority");
    f.dnsAllowed = true;
    expect(f.service->apply(f.actor, {}) == LocalAgentError::None, "explicit owner off repairs failed startup");
    expect(f.service->apply(f.actor, include()) == LocalAgentError::None, "re-enable");
    f.dnsAllowed = false;
    const auto previousProtects = f.protects;
    expect(f.service->apply(f.actor, {}) == LocalAgentError::Unavailable && f.protects == previousProtects &&
        f.policy->snapshot().mode == SplitTunnelMode::Include,
        "failed DNS disarm retains selected native guard and routes");
    f.dnsAllowed = true;
    bool nestedAccepted = true;
    f.onDns = [&] { std::thread worker([&] { nestedAccepted = f.service->learn({address()}); }); worker.join(); };
    expect(f.service->apply(f.actor, {}) == LocalAgentError::None && !f.service->ready() &&
        f.configuredDnsPolicy == SplitTunnelPolicy{},
        "idempotent Off did not disarm DNS while retaining unrelated native cleanup debt");
    expect(f.service->restore() && !nestedAccepted,
        "DNS callback during stop cannot deadlock or return an unprotected answer");
}

void retainedAddressCapAndPolicyEdits()
{
    Fixture f; expect(f.service->restore(), "restore");
    expect(f.service->apply(f.actor, include()) == LocalAgentError::None, "include");
    std::vector<WireGuardIpPrefix> hosts;
    for (std::size_t i = 0U; i < MaximumWindowsInverseLearnedPrefixes; ++i) hosts.push_back(address(static_cast<std::uint8_t>(i)));
    expect(f.service->learn(hosts), "bounded lifetime hosts");
    expect(!f.service->learn({address(250U)}), "capacity must reject DNS answer, never leak directly");
    auto changed = include(); changed.domains = {"other.test"};
    expect(f.service->apply(f.actor, changed) == LocalAgentError::None, "domain edit");
    expect(f.service->snapshot().learned.size() == MaximumWindowsInverseLearnedPrefixes,
        "app-cached learned hosts stay selected across edits");
    expect(f.service->apply(f.actor, {}) == LocalAgentError::None && f.service->snapshot().learned.empty(),
        "only explicit off releases learned lifetime hosts");
}

void stoppedMaintenanceReleasesOwnedDnsBeforeGuard()
{
    State state;
    WindowsInversePolicyRecord record; record.principal[0] = 1U; record.policy = include(); record.learned = {address()};
    state.current = {WindowsInversePolicyLoadStatus::Loaded, record};
    unsigned dnsCalls = 0U, guardCalls = 0U;
    const auto dns = [&] {
        ++dnsCalls;
        expect(state.current.record.policy.mode == SplitTunnelMode::Off && state.current.record.learned.empty(),
            "maintenance durable Off before removing DNS policy");
        return true;
    };
    const auto guard = [&] { ++guardCalls; expect(dnsCalls == 1U, "maintenance DNS removed before guard"); return true; };
    state.writeAllowed = false;
    expect(!releaseWindowsInversePolicyForMaintenance(state, dns, guard) && dnsCalls == 0U && guardCalls == 0U,
        "maintenance failed save retains DNS and native blocks");
    state.writeAllowed = true;
    expect(releaseWindowsInversePolicyForMaintenance(state, dns, guard) && guardCalls == 1U,
        "explicit stopped maintenance removes only composed owned resources");
    dnsCalls = guardCalls = 0U; state.current.status = WindowsInversePolicyLoadStatus::Refused;
    expect(!releaseWindowsInversePolicyForMaintenance(state, dns, guard) && dnsCalls == 0U && guardCalls == 0U,
        "unsafe state never authorizes maintenance rewrite");
    state.current = {WindowsInversePolicyLoadStatus::Missing, {}};
    expect(!releaseWindowsInversePolicyForMaintenance(state, [] { return false; }, guard) && guardCalls == 0U,
        "maintenance failed owned DNS disarm retains guard even from safe missing state");
}

void durableOffAdmissionDoesNotWaitForNativeMaintenanceRecovery()
{
    for (const bool failedDns : {true, false}) {
        Fixture f;
        WindowsInversePolicyRecord retained;
        retained.principal = f.actor.principalKey(); retained.policy = include(); retained.learned = {address()};
        f.state->current = {WindowsInversePolicyLoadStatus::Loaded, retained};
        unsigned maintenanceGuardCalls = 0U;
        expect(!releaseWindowsInversePolicyForMaintenance(*f.state,
                [failedDns] { return !failedDns; }, [&] { ++maintenanceGuardCalls; return false; }) &&
            f.state->current.record.policy == SplitTunnelPolicy{} &&
            maintenanceGuardCalls == (failedDns ? 0U : 1U),
            "failed maintenance must still leave its saved Off tombstone");
        // A saved Off does not prove either DNS or WFP cleanup. Preserve the
        // old store to cover refusal of a mode change while native debt exists.
        f.policy->set(include());
        f.dnsAllowed = !failedDns; f.protectAllowed = false; f.modeChangeAllowed = false;
        expect(!f.service->restore() && !f.service->ready(),
            "failed maintenance recovery unexpectedly proved native cleanup");
        f.dormant = true;
        const auto nativeCalls = f.operations.size();
        const auto writes = f.state->writes;
        auto freshLifetime = std::make_shared<Lifetime>();
        const auto freshOwner = DiagnosticActorTestFixture::make(1U, freshLifetime, 99U);
        expect(f.service->apply(freshOwner, {}) == (failedDns ? LocalAgentError::Unavailable : LocalAgentError::None),
            "durable Off did not require positive DNS cleanup independently of retained WFP debt");
        expect(!f.service->ready() && f.operations.size() == nativeCalls + 1U && f.state->writes == writes &&
            f.configuredDnsPolicy == SplitTunnelPolicy{},
            "idempotent durable Off published selectors or skipped owned DNS cleanup");
        expect(f.service->snapshot().principal == freshOwner.principalKey(),
            "explicit durable Off lost the refreshed owner principal");
        expect(f.policy->matchesConnection({}, freshOwner.principalKey(), freshOwner.authorizationEpoch()),
            "explicit durable Off did not refresh its fresh-process binding");
        expect(f.service->apply(DiagnosticActorTestFixture::make(2U, freshLifetime), {}) == LocalAgentError::Rejected &&
            f.operations.size() == nativeCalls + 1U && f.state->writes == writes,
            "foreign principal claimed an unhealthy Off tombstone or retried native cleanup");
        expect(f.service->apply(freshOwner, {}, false) == LocalAgentError::Unavailable &&
            f.operations.size() == nativeCalls + 1U,
            "implicit Connect used durable Off acknowledgement as native cleanup proof");
        f.dnsAllowed = f.protectAllowed = true; f.dormant = false;
        expect(f.service->apply(freshOwner, {}, false) == LocalAgentError::None && f.service->ready(),
            "Connect could not activate Off after independent recovery proved cleanup");
    }
}

void durableOffWithNoPrincipalAdmitsExplicitOwnerWithoutNativeWork()
{
    Fixture f;
    f.state->current = {WindowsInversePolicyLoadStatus::Loaded, {}};
    f.dnsAllowed = false;
    expect(!f.service->restore() && !f.service->ready(), "unowned Off fixture must retain DNS debt");
    const auto nativeCalls = f.operations.size();
    expect(f.service->apply(f.actor, {}) == LocalAgentError::Unavailable &&
        f.service->snapshot().principal == f.actor.principalKey() &&
        f.state->current.record.principal == f.actor.principalKey(),
        "explicit durable Off did not retain owner while reporting failed DNS cleanup");
    expect(f.operations.size() == nativeCalls + 1U && !f.service->ready(),
        "principal refresh skipped DNS cleanup or erased native cleanup debt");
}

void stoppedOwnerStagesEveryDirectionUntilConnectCleanupProof()
{
    auto excluded = applications(SplitTunnelMode::Exclude);
    excluded.executables = {"D:\\Apps\\Changed\\changed.exe"};
    for (const auto& selected : std::vector<SplitTunnelPolicy>{{}, excluded,
            applications(SplitTunnelMode::Include), include(),
            {.mode = SplitTunnelMode::Exclude, .prefixes = {{0x01010101U, 32U}}}}) {
        Fixture f;
        expect(f.service->restore() &&
            f.service->apply(f.actor, applications(SplitTunnelMode::Exclude)) == LocalAgentError::None,
            "stopped owner fixture did not first admit an ordinary executable policy");
        f.dormant = true; f.modeChangeAllowed = false; f.lifetime->available = false;
        auto freshLifetime = std::make_shared<Lifetime>();
        const auto freshOwner = DiagnosticActorTestFixture::make(1U, freshLifetime, 42U);
        const auto nativeCalls = f.operations.size();
        const auto writes = f.state->writes;
        expect(f.service->apply(freshOwner, selected) == LocalAgentError::None &&
            f.state->writes == writes + 1U && f.state->current.record.policy == selected &&
            f.policy->snapshot() == selected && !f.service->ready(),
            "fresh same-principal owner could not durably stage policy after Stop");
        expect(f.operations.size() == nativeCalls + 1U && f.operations.back() == "dns" &&
            f.configuredDnsPolicy == SplitTunnelPolicy{},
            "dormant policy admission failed to disarm DNS or published native selectors before Connect cleanup proof");
        expect(f.dormantCalls == 1U && f.stagedDormantPolicy == selected,
            "dormant policy did not replace the stopped wrapper's previous selector cache");
        expect(f.service->apply(freshOwner, selected, false) == LocalAgentError::Unavailable &&
            f.operations.size() == nativeCalls + 1U,
            "implicit Connect activated a staged policy before the stopped fence reset");
        const auto protects = f.protects, applicationCalls = f.applicationCalls, dnsCalls = f.dnsCalls;
        expect(f.service->restore() && !f.service->ready() && f.protects == protects &&
            f.applicationCalls == applicationCalls && f.dnsCalls == dnsCalls + 1U &&
            f.configuredDnsPolicy == SplitTunnelPolicy{},
            "dormant recovery did not finish DNS cleanup without activating selectors");
        expect(f.service->apply(DiagnosticActorTestFixture::make(2U, freshLifetime), selected) ==
            LocalAgentError::Rejected && f.state->writes == writes + 1U,
            "foreign principal replaced a stopped owner's dormant policy");
        f.dormant = false;
        expect(f.service->apply(freshOwner, selected, false) == LocalAgentError::None && f.service->ready() &&
            f.stagedApplications == selected && f.state->writes == writes + 1U,
            "admitted Connect could not activate exact dormant selectors after cleanup proof");
    }
}

void failedDormantCacheStagingRetainsDurableRecoveryAuthority()
{
    Fixture f;
    expect(f.service->restore() &&
        f.service->apply(f.actor, applications(SplitTunnelMode::Exclude)) == LocalAgentError::None,
        "dormant cache failure fixture");
    f.dormant = true; f.dormantStageAllowed = false;
    const auto nativeCalls = f.operations.size();
    expect(f.service->apply(f.actor, applications(SplitTunnelMode::Include)) == LocalAgentError::Unavailable &&
        f.state->current.record.policy == applications(SplitTunnelMode::Include) &&
        !f.service->ready() && f.operations.size() == nativeCalls + 1U && f.operations.back() == "dns",
        "failed dormant cache staging lost durable authority or published native policy");
    expect(f.service->apply(f.actor, {}) == LocalAgentError::Unavailable &&
        f.state->current.record.policy == SplitTunnelPolicy{} && f.operations.size() == nativeCalls + 2U,
        "failed dormant Off cache staging did not retain its saved tombstone");
    expect(f.service->apply(f.actor, {}) == LocalAgentError::None &&
        !f.service->ready() && f.operations.size() == nativeCalls + 3U,
        "already durable Off was blocked by a failed dormant cache refresh");
    f.dormant = false; f.dormantStageAllowed = true;
    expect(f.service->apply(f.actor, {}, false) == LocalAgentError::None && f.service->ready(),
        "admitted Connect could not recover the dormant Off tombstone");
}

void initialAndRepeatedDormantRestoreFinishCleanupBeforeConnectActivation()
{
    Fixture f;
    WindowsInversePolicyRecord record;
    record.principal = f.actor.principalKey(); record.policy = applications(SplitTunnelMode::Include);
    f.state->current = {WindowsInversePolicyLoadStatus::Loaded, record};
    f.dormant = true;
    expect(f.service->restore() && !f.service->ready() && f.policy->snapshot() == record.policy &&
        f.operations == std::vector<std::string>{"dns"} && f.configuredDnsPolicy == SplitTunnelPolicy{} &&
        f.dormantCalls == 1U && f.stagedDormantPolicy == record.policy && f.state->writes == 0U,
        "initial stopped restore published selected apps/DNS or left recovery blocked");
    expect(f.service->restore() && !f.service->ready() && f.dnsCalls == 2U &&
        f.protects == 0U && f.applicationCalls == 0U && f.dormantCalls == 2U && f.state->writes == 0U,
        "repeated dormant restore did not complete cleanup-only recovery");
    f.dnsAllowed = false;
    expect(!f.service->restore() && !f.service->ready() && f.configuredDnsPolicy == SplitTunnelPolicy{} &&
        f.protects == 0U && f.applicationCalls == 0U && f.dormantCalls == 2U,
        "failed DNS cleanup granted dormant recovery or published native policy");
    f.dnsAllowed = true; f.dormantStageAllowed = false;
    expect(!f.service->restore() && !f.service->ready() && f.protects == 0U && f.applicationCalls == 0U,
        "failed stopped selector cache granted recovery readiness");
    f.dormantStageAllowed = true;
    expect(f.service->restore() && !f.service->ready() &&
        f.service->apply(f.actor, record.policy, false) == LocalAgentError::Unavailable &&
        f.protects == 0U && f.applicationCalls == 0U,
        "successful dormant recovery bypassed the next Connect interruption proof");
    f.dormant = false;
    expect(f.service->apply(f.actor, record.policy, false) == LocalAgentError::None && f.service->ready() &&
        f.stagedApplications == record.policy && f.configuredDnsPolicy == record.policy && f.protects == 1U &&
        f.applicationCalls == 1U && f.state->writes == 0U,
        "Connect did not activate exact restored selectors after independent cleanup proof");
}

void conditionalOffAdmissionReadsCurrentDurablePolicyWithoutNativeOrStoreWork()
{
    Fixture f;
    expect(f.service->restore(), "conditional Off fixture restore");
    for (unsigned iteration = 0U; iteration < 100U; ++iteration)
        expect(f.service->validateConnectionPolicy(f.actor, {}) == LocalAgentError::None,
            "already-Off primary required explicit preference recovery");
    expect(f.state->writes == 0U && f.operations.empty() && f.dormantCalls == 0U,
        "clean primary admission touched storage/native/dormant callbacks");

    for (const auto& policy : std::vector<SplitTunnelPolicy>{include(), applications(SplitTunnelMode::Include),
             applications(SplitTunnelMode::Exclude),
             {.mode = SplitTunnelMode::Exclude, .prefixes = {{0x08080808U, 32U}}}}) {
        expect(f.service->apply(f.actor, policy) == LocalAgentError::None, "conditional retained policy setup");
        const auto writes = f.state->writes, dormantCalls = f.dormantCalls;
        const auto nativeCalls = f.operations.size();
        for (unsigned iteration = 0U; iteration < 100U; ++iteration)
            expect(f.service->validateConnectionPolicy(f.actor, {}) == LocalAgentError::SplitPolicyRecoveryRequired,
                "current durable policy mismatch did not request typed explicit Off");
        expect(f.service->snapshot().policy == policy && f.state->writes == writes &&
            f.operations.size() == nativeCalls && f.dormantCalls == dormantCalls,
            "typed recovery probe mutated retained authority or retried native work");
        expect(f.service->apply(f.actor, {}) == LocalAgentError::None &&
            f.service->validateConnectionPolicy(f.actor, {}) == LocalAgentError::None,
            "explicit Off did not remove the recovery requirement");
    }
}

void conditionalOffAdmissionRefusesForeignInvalidAndMissingAuthority()
{
    Fixture f;
    expect(f.service->validateConnectionPolicy(f.actor, {}) == LocalAgentError::CapabilityUnavailable,
        "unrestored policy was inferred as Off");
    expect(f.service->restore() && f.service->apply(f.actor, include()) == LocalAgentError::None,
        "conditional refusal fixture");
    const auto writes = f.state->writes;
    const auto nativeCalls = f.operations.size();
    const auto foreign = DiagnosticActorTestFixture::make(2U, f.lifetime);
    expect(f.service->validateConnectionPolicy(foreign, {}) == LocalAgentError::Rejected,
        "foreign principal was given a retained-policy recovery hint");
    auto invalid = SplitTunnelPolicy{}; invalid.domains = {"example.test"};
    expect(f.service->validateConnectionPolicy(f.actor, invalid) == LocalAgentError::InvalidRequest,
        "invalid Off was treated as no-intent recovery");
    f.lifetime->available = false;
    expect(f.service->validateConnectionPolicy(f.actor, {}) == LocalAgentError::AuthenticationRequired,
        "dead actor was allowed to request policy recovery");
    expect(f.state->writes == writes && f.operations.size() == nativeCalls && f.service->snapshot().policy == include(),
        "refused read-only admission changed durable/native authority");
}

void conditionalOffAdmissionSurvivesServiceRestartAndPreservesCleanupDebt()
{
    Fixture f;
    WindowsInversePolicyRecord retained;
    retained.principal = f.actor.principalKey(); retained.policy = include();
    f.state->current = {WindowsInversePolicyLoadStatus::Loaded, retained};
    f.dormant = true;
    expect(f.service->restore(), "conditional restart dormant restore");
    const auto writes = f.state->writes, dormantCalls = f.dormantCalls;
    const auto nativeCalls = f.operations.size();
    expect(f.service->validateConnectionPolicy(f.actor, {}) == LocalAgentError::SplitPolicyRecoveryRequired &&
        !f.service->ready() && f.state->writes == writes && f.operations.size() == nativeCalls &&
        f.dormantCalls == dormantCalls && f.policy->snapshot() == retained.policy,
        "service restart reused a stale Off acknowledgement or probe activated dormant policy");

    Fixture debt;
    debt.state->current = {WindowsInversePolicyLoadStatus::Loaded, {.principal = debt.actor.principalKey()}};
    debt.dnsAllowed = false;
    expect(!debt.service->restore(), "conditional Off debt restore must fail");
    const auto debtCalls = debt.operations.size();
    expect(debt.service->validateConnectionPolicy(debt.actor, {}) == LocalAgentError::None &&
        !debt.service->ready() && debt.operations.size() == debtCalls && debt.state->writes == 0U,
        "already-Off probe erased cleanup debt or performed native maintenance");
    expect(debt.service->apply(debt.actor, {}, false) == LocalAgentError::Unavailable && !debt.service->ready(),
        "already-Off probe substituted for actual Connect cleanup/readiness");
}

void excludedDomainsPersistActualAnswersAndRefuseUnpublishedOrForeignAuthority()
{
    Fixture f;
    SplitTunnelPolicy selected{.mode = SplitTunnelMode::Exclude, .domains = {"api.ipify.org"}};
    expect(f.service->restore() && f.service->apply(f.actor, selected) == LocalAgentError::None,
        "domain-only Exclude could not activate suffix authority");
    const auto roundtrip = decodeWindowsInversePolicyRecord(*encodeWindowsInversePolicyRecord(f.service->snapshot()));
    expect(roundtrip && roundtrip->policy == selected, "Exclude domain codec lost suffix");
    f.onProtect = [&] { expect(f.state->current.record.learned == std::vector{address()},
        "Exclude DNS bypass preceded durable actual answer"); };
    expect(f.service->learn({address()}), "Exclude actual A answer refused");
    f.onProtect = {};
    expect(!f.service->learn({ipv6()}) &&
        !f.service->learn({{{WireGuardAddressFamily::Ipv4, {10U, 0U, 0U, 1U}}, 32U}}),
        "Exclude DNS answer widened to IPv6 or private scope");
    f.protectAllowed = false;
    expect(!f.service->learn({address(9U)}) && f.service->snapshot().learned.size() == 2U,
        "failed bypass ACK returned success or forgot durable retry authority");
    f.protectAllowed = true;
    expect(f.service->learn({address(9U)}), "Exclude repeated actual answer could not retry publication");
    auto foreignLifetime = std::make_shared<Lifetime>();
    const auto foreign = DiagnosticActorTestFixture::make(2U, foreignLifetime);
    expect(f.service->apply(foreign, selected) == LocalAgentError::Rejected,
        "foreign principal replaced retained domain bypass authority");
    selected.domains = {"replacement.test"};
    expect(f.service->apply(f.actor, selected) == LocalAgentError::None && f.service->snapshot().learned.empty(),
        "removed Exclude suffix retained learned direct permissions");
}

void bothSiteDirectionsDisarmOnDisconnectedBindingAndResumeOnlyWhenLive()
{
    for (const auto direction : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        Fixture f;
        SplitTunnelPolicy selected{.mode = direction, .domains = {"api.ipify.org"}};
        f.dnsConnected = false;
        expect(f.service->restore() && f.service->apply(f.actor, selected) == LocalAgentError::None &&
            f.service->ready() && !f.dnsPathPresent && f.configuredDnsPolicy == SplitTunnelPolicy{},
            "disconnected policy admission installed an answer path");
        f.dnsConnected = true;
        f.onDns = [&] { f.dnsConnected = false; }; // Availability changes after the effective policy was selected.
        expect(f.service->synchronizeDns() && f.dnsPathPresent && f.configuredDnsPolicy == selected,
            "availability race returned successful Off for an active selected DNS policy");
        f.onDns = {}; f.dnsConnected = true;
        expect(f.service->synchronizeDns() && f.dnsPathPresent && f.configuredDnsPolicy == selected &&
            f.service->learn({address()}), "active binding failed to arm selected DNS through production policy service");
        const auto activeCalls = f.dnsCalls;
        expect(f.service->synchronizeDns() && f.dnsCalls == activeCalls,
            "steady live binding rewrote NRPT and flushed cache every poll");
        f.dnsConnected = false;
        expect(f.service->suspendDns() && !f.dnsPathPresent && f.service->synchronizeDns() &&
            !f.dnsPathPresent && f.service->snapshot().policy == selected &&
            f.service->snapshot().learned == std::vector{address()},
            "Stop left an answer path or changed durable selected intent");
        const auto stoppedCalls = f.dnsCalls;
        expect(f.service->synchronizeDns() && f.dnsCalls == stoppedCalls && !f.dnsPathPresent,
            "disconnected maintenance rearmed selected DNS");
        f.dnsConnected = true;
        expect(f.service->synchronizeDns() && f.dnsPathPresent,
            "new live binding could not restore the exact retained suffix policy");
    }
}

void bothSiteDirectionsExplicitOffDisarmsWhileDormantAndRetriesAlreadyOff()
{
    for (const auto direction : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        Fixture f;
        const SplitTunnelPolicy selected{.mode = direction, .domains = {"api.ipify.org"}};
        expect(f.service->restore() && f.service->apply(f.actor, selected) == LocalAgentError::None && f.dnsPathPresent,
            "dormant Off fixture did not first arm selected DNS");
        f.dormant = true; f.dnsConnected = false;
        const auto protects = f.protects, applications = f.applicationCalls;
        expect(f.service->apply(f.actor, {}) == LocalAgentError::None && !f.dnsPathPresent &&
            f.service->snapshot().policy == SplitTunnelPolicy{} &&
            f.protects == protects && f.applicationCalls == applications,
            "Off while disconnected skipped DNS cleanup or activated selector publication");
        f.dnsPathPresent = true; // A stale owned rule is never proved absent by durable Off alone.
        expect(f.service->apply(f.actor, {}) == LocalAgentError::None && !f.dnsPathPresent,
            "idempotent disconnected Off trusted saved preference instead of removing stale DNS");
        f.dnsAllowed = false;
        expect(f.service->apply(f.actor, {}) == LocalAgentError::Unavailable,
            "failed disconnected DNS cleanup was acknowledged as complete Off");
        f.dnsAllowed = true;
        expect(f.service->apply(f.actor, {}) == LocalAgentError::None && !f.dnsPathPresent,
            "failed disconnected Off could not retry its cleanup");
        f.onDns = [] { throw std::runtime_error("injected DNS cleanup exception"); };
        expect(f.service->apply(f.actor, {}) == LocalAgentError::Unavailable && !f.service->dnsCleanupComplete(),
            "exceptional already-Off cleanup retained a positive disarm receipt");
        f.onDns = {};
        const auto beforeRetry = f.dnsCalls;
        expect(f.service->suspendDns() && f.dnsCalls == beforeRetry + 1U && f.service->dnsCleanupComplete(),
            "exceptional cleanup reused the stale Off cache instead of retrying the actual disarm");
    }
}

void bothSiteDirectionsServiceRestoreKeepsDnsDisarmedUntilObservedSession()
{
    for (const auto direction : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        Fixture f;
        const SplitTunnelPolicy selected{.mode = direction, .domains = {"api.ipify.org"}};
        WindowsInversePolicyRecord retained{.principal = f.actor.principalKey(), .policy = selected, .learned = {address()}};
        f.state->current = {WindowsInversePolicyLoadStatus::Loaded, retained};
        f.dnsConnected = false; f.dnsPathPresent = true;
        expect(f.service->restore() && !f.dnsPathPresent && f.configuredDnsPolicy == SplitTunnelPolicy{} &&
            f.service->snapshot() == retained && f.state->writes == 0U,
            "service restart restored NRPT from durable preference without a current session");
        f.dnsConnected = true;
        expect(f.service->synchronizeDns() && f.dnsPathPresent && f.configuredDnsPolicy == selected,
            "observed recovered session could not arm retained selected DNS");
        f.dnsConnected = false;
        expect(f.service->synchronizeDns() && !f.dnsPathPresent,
            "native binding disappearance retained a DNS answer path");
    }
}

void durableConnectedRestoreBindsExactSavedOwnerWithoutGuiOrPreferenceWriteInBothSiteDirections()
{
    for (const auto direction : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        Fixture f;
        const SplitTunnelPolicy selected{.mode = direction, .domains = {"restore.example"}};
        const WindowsInversePolicyRecord saved{.principal = f.actor.principalKey(),
            .policy = selected, .learned = {address()}};
        f.state->current = {WindowsInversePolicyLoadStatus::Loaded, saved};
        f.dnsConnected = false; f.dnsPathPresent = true;
        f.lifetime->available = false; // A service continuation has no surviving GUI process authority.
        expect(f.service->restore() && !f.dnsPathPresent &&
            !f.policy->matchesConnection(selected, saved.principal, 91U), "restore authority fixture");
        f.operations.clear();
        f.state->writeAllowed = false;
        f.onApplications = [&] {
            expect(f.state->current.record == saved && f.policy->snapshot() == selected && !f.dnsPathPresent,
                "restore staged applications before exact durable policy proof or exposed DNS while disconnected");
        };
        f.onProtect = [&] {
            expect(f.stagedApplications == selected && !f.policy->matchesConnection(selected, saved.principal, 91U),
                "restore bound the session before selector protection completed");
        };
        expect(f.service->restoreConnectionPolicy(saved.principal, 91U) && f.service->ready() &&
            f.policy->matchesConnection(selected, saved.principal, 91U) &&
            !f.policy->matchesConnection(selected, saved.principal, 90U) &&
            f.service->snapshot() == saved && f.state->current.record == saved && f.state->writes == 0U &&
            f.operations == std::vector<std::string>{"applications", "protect"} &&
            f.configuredDnsPolicy == SplitTunnelPolicy{} && !f.dnsPathPresent,
            "durable Connected continuation adopted an owner, saved preferences, skipped protection or armed disconnected DNS");
        f.dnsConnected = true;
        expect(f.service->synchronizeDns() && f.dnsPathPresent && f.configuredDnsPolicy == selected &&
            f.policy->matchesConnection(selected, saved.principal, 91U) && f.state->writes == 0U,
            "observed restored binding could not arm the exact retained site DNS policy");
        f.dnsConnected = false;
        expect(f.service->synchronizeDns() && !f.dnsPathPresent && f.service->snapshot() == saved,
            "restored session loss retained a DNS answer path or changed the user's durable policy");
    }
}

void durableConnectedRestoreRefusesChangedAuthorityAndStoppedFenceBeforeNativeEffects()
{
    using OwnerKey = AuthenticatedDiagnosticActor::OwnerKey;
    using Mutation = std::function<void(Fixture&, OwnerKey&, std::uint64_t&)>;
    const std::vector<std::pair<const char*, Mutation>> mutations{
        {"foreign restore principal", [](Fixture&, auto& owner, auto&) { owner[0] = 2U; }},
        {"empty restore principal", [](Fixture&, auto& owner, auto&) { owner = {}; }},
        {"zero restore epoch", [](Fixture&, auto&, auto& epoch) { epoch = 0U; }},
        {"changed durable policy", [](Fixture& f, auto&, auto&) { f.state->current.record.policy.domains = {"changed.example"}; }},
        {"changed durable owner", [](Fixture& f, auto&, auto&) { f.state->current.record.principal[0] = 2U; }},
        {"changed durable learned addresses", [](Fixture& f, auto&, auto&) { f.state->current.record.learned.push_back(address(9U)); }},
        {"refused durable load", [](Fixture& f, auto&, auto&) { f.state->current.status = WindowsInversePolicyLoadStatus::Refused; }},
        {"missing durable active policy", [](Fixture& f, auto&, auto&) { f.state->current.status = WindowsInversePolicyLoadStatus::Missing; }},
        {"invalid durable learned prefix", [](Fixture& f, auto&, auto&) { f.state->current.record.learned[0].prefixLength = 24U; }},
        {"changed current policy snapshot", [](Fixture& f, auto&, auto&) {
            auto changed = f.policy->snapshot(); changed.domains = {"changed.example"}; f.policy->set(changed);
        }},
        {"newer stopped connection fence", [](Fixture& f, auto&, auto&) { f.dormant = true; }},
    };
    for (const auto direction : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        for (const auto& [name, mutate] : mutations) {
            Fixture f;
            const SplitTunnelPolicy selected{.mode = direction, .domains = {"restore.example"}};
            const WindowsInversePolicyRecord saved{.principal = f.actor.principalKey(),
                .policy = selected, .learned = {address()}};
            f.state->current = {WindowsInversePolicyLoadStatus::Loaded, saved}; f.dnsConnected = false;
            expect(f.service->restore(), "refused restore fixture");
            auto principal = saved.principal; std::uint64_t epoch = 91U;
            mutate(f, principal, epoch);
            const auto nativeCalls = f.operations.size();
            const auto currentPolicy = f.policy->snapshot();
            const auto durableRecord = f.state->current.record;
            expect(!f.service->restoreConnectionPolicy(principal, epoch) &&
                f.operations.size() == nativeCalls && f.state->writes == 0U &&
                f.service->snapshot() == saved && f.state->current.record == durableRecord &&
                f.policy->snapshot() == currentPolicy && !f.policy->ownedBy(saved.principal, 91U) && !f.dnsPathPresent,
                name);
        }
    }
    Fixture fresh;
    expect(!fresh.service->restoreConnectionPolicy(fresh.actor.principalKey(), 91U) &&
        fresh.operations.empty() && fresh.state->writes == 0U, "unrestored service admitted durable continuation");
}

void durableConnectedRestoreDoesNotBindUntilSelectorActivationSucceedsAndCanRetry()
{
    for (const auto direction : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        for (const bool failApplications : {false, true}) {
            Fixture f;
            const SplitTunnelPolicy selected{.mode = direction, .domains = {"restore.example"}};
            const WindowsInversePolicyRecord saved{.principal = f.actor.principalKey(),
                .policy = selected, .learned = {address()}};
            f.state->current = {WindowsInversePolicyLoadStatus::Loaded, saved}; f.dnsConnected = false;
            expect(f.service->restore(), "activation failure restore fixture");
            f.applicationsAllowed = !failApplications; f.protectAllowed = failApplications;
            expect(!f.service->restoreConnectionPolicy(saved.principal, 91U) && !f.service->ready() &&
                !f.policy->ownedBy(saved.principal, 91U) && !f.dnsPathPresent &&
                f.service->snapshot() == saved && f.state->current.record == saved && f.state->writes == 0U,
                "failed restored selector activation granted a bound session or rewrote durable authority");
            f.applicationsAllowed = f.protectAllowed = true;
            expect(f.service->restoreConnectionPolicy(saved.principal, 92U) && f.service->ready() &&
                f.policy->matchesConnection(selected, saved.principal, 92U) &&
                !f.policy->ownedBy(saved.principal, 91U) && !f.dnsPathPresent && f.state->writes == 0U,
                "failed restored selector activation could not retry exact authority without an extra durable preference write");
        }
    }
}

void admittedReconnectRefreshesApplicationImagesWithoutRewritingPreferencesOrDns()
{
    Fixture f;
    const auto selected = applications(SplitTunnelMode::Exclude);
    expect(f.service->restore() && f.service->apply(f.actor, selected, true) == LocalAgentError::None,
        "application refresh fixture");
    const auto writes = f.state->writes;
    const auto dns = f.dnsCalls;
    f.operations.clear();
    expect(f.service->apply(f.actor, selected, false) == LocalAgentError::None &&
        f.operations == std::vector<std::string>{"applications", "protect"} && f.state->writes == writes &&
        f.dnsCalls == dns && f.service->snapshot().policy == selected,
        "an admitted Connect reused stale app identities or rewrote unrelated policy");
}
}

int main()
{
    unsigned total = 0U, passed = 0U;
    const auto run = [&](const char* name, const auto& test) {
        ++total;
        try { test(); ++passed; }
        catch (const std::exception& error) { std::cerr << "FAIL " << name << ": " << error.what() << '\n'; }
    };
#define RUN(test) run(#test, test)
    RUN(codecRejectsInvalidAuthority); RUN(restoreBeforeNetworkAndNoImplicitOff); RUN(ownerAndExplicitRelease);
    RUN(dnsNeverEscapesBeforePersistenceAndProtection); RUN(failuresRetainCompleteRecoverablePolicy);
    RUN(retainedAddressCapAndPolicyEdits); RUN(stoppedMaintenanceReleasesOwnedDnsBeforeGuard);
    RUN(privateTunnelDnsAnswersRemainSelectedAndDurable); RUN(applicationCodecIsStrictAndReadsLegacySites);
    RUN(routingRulesCodecRetainsTransportAndBlockAuthority); RUN(routingRulesRecordHonorsLargeRuleAndMatcherBoundaries);
    RUN(liveRoutingPolicyCommitsOnlyAfterDataplaneAndRetainsOldAuthorityOnFailure);
    RUN(liveApplicationListChangesPreserveSiteAuthority); RUN(liveApplicationPolicyRequiresExactConnectionOwnership);
    RUN(liveApplicationListKeepsOrderedRoutingAuthority);
    RUN(liveApplicationPolicyRestoresExactAuthorityAfterCommitFaults);
    RUN(applicationOnlyPoliciesStageBeforeAtomicGuardAndDns); RUN(applicationFailuresRetainRecoverableAuthorityAndOldGuard);
    RUN(applicationOwnerSurvivesGuiAndServiceRestart); RUN(applicationCapabilityRequiresNativeStagingAndDisconnectedEdits);
    RUN(durableOffAdmissionDoesNotWaitForNativeMaintenanceRecovery); RUN(durableOffWithNoPrincipalAdmitsExplicitOwnerWithoutNativeWork);
    RUN(stoppedOwnerStagesEveryDirectionUntilConnectCleanupProof); RUN(failedDormantCacheStagingRetainsDurableRecoveryAuthority);
    RUN(initialAndRepeatedDormantRestoreFinishCleanupBeforeConnectActivation);
    RUN(conditionalOffAdmissionReadsCurrentDurablePolicyWithoutNativeOrStoreWork);
    RUN(conditionalOffAdmissionRefusesForeignInvalidAndMissingAuthority);
    RUN(conditionalOffAdmissionSurvivesServiceRestartAndPreservesCleanupDebt);
    RUN(excludedDomainsPersistActualAnswersAndRefuseUnpublishedOrForeignAuthority);
    RUN(bothSiteDirectionsDisarmOnDisconnectedBindingAndResumeOnlyWhenLive);
    RUN(bothSiteDirectionsExplicitOffDisarmsWhileDormantAndRetriesAlreadyOff);
    RUN(bothSiteDirectionsServiceRestoreKeepsDnsDisarmedUntilObservedSession);
    RUN(durableConnectedRestoreBindsExactSavedOwnerWithoutGuiOrPreferenceWriteInBothSiteDirections);
    RUN(durableConnectedRestoreRefusesChangedAuthorityAndStoppedFenceBeforeNativeEffects);
    RUN(durableConnectedRestoreDoesNotBindUntilSelectorActivationSucceedsAndCanRetry);
    RUN(admittedReconnectRefreshesApplicationImagesWithoutRewritingPreferencesOrDns);
#undef RUN
    std::cout << "Windows inverse policy service tests: " << passed << '/' << total
        << " passed (injected storage/native/DNS only)\n";
    return passed == total ? 0 : 1;
}
