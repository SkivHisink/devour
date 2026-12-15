#include "agent/windows/WindowsInversePolicyService.h"
#include "agent/windows/WindowsInverseDns.h"
#include "agent/windows/WindowsNamedPipeBudget.h"
#include "agent/windows/WindowsSplitPolicyDiagnostics.h"
#include "diagnostics/DiagnosticSpan.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <utility>

#ifdef _WIN32
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace devour::agent {
namespace {
using Json = nlohmann::json;

template<std::size_t N>
std::string hex(const std::array<std::uint8_t, N>& bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result(N * 2U, '0');
    for (std::size_t i = 0U; i < N; ++i) {
        result[i * 2U] = digits[bytes[i] >> 4U];
        result[i * 2U + 1U] = digits[bytes[i] & 15U];
    }
    return result;
}

template<std::size_t N>
bool unhex(const Json& value, std::array<std::uint8_t, N>& bytes)
{
    if (!value.is_string()) return false;
    const auto& text = value.get_ref<const std::string&>();
    if (text.size() != N * 2U) return false;
    const auto digit = [](const char c) -> int {
        return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
    };
    for (std::size_t i = 0U; i < N; ++i) {
        const auto a = digit(text[i * 2U]), b = digit(text[i * 2U + 1U]);
        if (a < 0 || b < 0) return false;
        bytes[i] = static_cast<std::uint8_t>((a << 4U) | b);
    }
    return true;
}

bool boundedUnsigned(const Json& value, const std::uint64_t maximum)
{ return value.is_number_unsigned() && value.get<std::uint64_t>() <= maximum; }

bool readRoutingRules(const Json& value, SplitTunnelPolicy& policy)
{
    if (!value.is_array() || value.size() != 2U || !boundedUnsigned(value[0], 2U) ||
        !value[1].is_array() || value[1].size() > MaximumRoutingRules) return false;
    policy.routingRulesEnabled = true;
    policy.routingFinal = static_cast<RoutingRuleAction>(value[0].get<unsigned>());
    policy.routingRules.reserve(value[1].size());
    std::size_t total = 0U;
    for (const auto& entry : value[1]) {
        if (!entry.is_array() || (entry.size() != 3U && entry.size() != 4U) ||
            !boundedUnsigned(entry[0], static_cast<unsigned>(RoutingRuleAction::Block)) ||
            !entry[1].is_array() || !entry[2].is_array() ||
            entry[1].size() + entry[2].size() > MaximumRoutingRuleMatchers ||
            (entry.size() == 4U && !boundedUnsigned(entry[3], static_cast<unsigned>(RoutingRuleNetwork::Udp)))) return false;
        total += entry[1].size() + entry[2].size();
        if (total > MaximumRoutingMatchersTotal) return false;
        policy.routingRules.push_back({.action = static_cast<RoutingRuleAction>(entry[0].get<unsigned>()),
            .domains = entry[1].get<std::vector<std::string>>(), .ips = entry[2].get<std::vector<std::string>>(),
            .network = entry.size() == 4U ? static_cast<RoutingRuleNetwork>(entry[3].get<unsigned>()) : RoutingRuleNetwork::Any});
    }
    return true;
}

bool validLearned(const WireGuardIpPrefix& prefix)
{
    if (prefix.address.family == WireGuardAddressFamily::Ipv4) {
        if (prefix.prefixLength != 32U ||
            std::ranges::any_of(prefix.address.bytes.begin() + 4, prefix.address.bytes.end(),
                [](const auto byte) { return byte != 0U; })) return false;
        const auto& b = prefix.address.bytes;
        return isValidSplitTunnelPrefix({(std::uint32_t(b[0]) << 24U) | (std::uint32_t(b[1]) << 16U) |
            (std::uint32_t(b[2]) << 8U) | b[3], 32U});
    }
    return prefix.address.family == WireGuardAddressFamily::Ipv6 && prefix.prefixLength == 128U &&
        isValidSplitTunnelIpv6Prefix({prefix.address.bytes, 128U});
}

bool validRecord(const WindowsInversePolicyRecord& record)
{
    if (!isValidSplitTunnelPolicy(record.policy) ||
        record.learned.size() > MaximumWindowsInverseLearnedPrefixes) return false;
    if (record.policy.routingRulesEnabled && record.principal == AuthenticatedDiagnosticActor::OwnerKey{}) return false;
    if (record.policy.mode == SplitTunnelMode::Off) return record.learned.empty();
    const bool excludedDomains = record.policy.mode == SplitTunnelMode::Exclude && !record.policy.domains.empty();
    if (record.policy.mode != SplitTunnelMode::Include && !excludedDomains && !record.learned.empty()) return false;
    if (record.principal == AuthenticatedDiagnosticActor::OwnerKey{}) return false;
    for (std::size_t i = 0U; i < record.learned.size(); ++i) {
        if (!validLearned(record.learned[i]) || (excludedDomains &&
            (record.learned[i].address.family != WireGuardAddressFamily::Ipv4 ||
             !isPublicSplitTunnelPrefix({(std::uint32_t(record.learned[i].address.bytes[0]) << 24U) |
                (std::uint32_t(record.learned[i].address.bytes[1]) << 16U) |
                (std::uint32_t(record.learned[i].address.bytes[2]) << 8U) | record.learned[i].address.bytes[3], 32U}))) ||
            std::find(record.learned.begin(), record.learned.begin() + i, record.learned[i]) != record.learned.begin() + i)
            return false;
    }
    return true;
}

bool recordInverseRecoveryFailure(const unsigned reason) noexcept
{
    // Restore also runs at boot and on background recovery. Do not attribute
    // those failures to a client command that may not have been sent.
    diagnostics::record(diagnostics::Event::AgentCommandResult, {
        {diagnostics::Field::Operation, 761U},
        {diagnostics::Field::NativeSubstep, reason},
        {diagnostics::Field::AgentError, static_cast<std::uint64_t>(LocalAgentError::Unavailable)},
        {diagnostics::Field::Success, false},
    });
    return false;
}
}

std::optional<std::string> encodeWindowsInversePolicyRecord(const WindowsInversePolicyRecord& record) noexcept
{
    try {
        if (!validRecord(record)) return {};
        Json prefixes = Json::array(), ipv6 = Json::array(), learned = Json::array();
        for (const auto& prefix : record.policy.prefixes) prefixes.push_back({prefix.address, prefix.length});
        for (const auto& prefix : record.policy.ipv6Prefixes) ipv6.push_back({hex(prefix.address), prefix.length});
        for (const auto& prefix : record.learned) learned.push_back({static_cast<unsigned>(prefix.address.family),
            hex(prefix.address.bytes), prefix.prefixLength});
        Json encoded{{"schema", record.policy.routingRulesEnabled ? 3U : 2U}, {"principal", hex(record.principal)},
            {"mode", static_cast<unsigned>(record.policy.mode)}, {"ipv4", std::move(prefixes)},
            {"ipv6", std::move(ipv6)}, {"domains", record.policy.domains}, {"learned", std::move(learned)},
            {"applications_mode", static_cast<unsigned>(record.policy.applicationsMode)},
            {"executables", record.policy.executables}};
        if (record.policy.routingRulesEnabled) {
            auto rules = Json::array();
            for (const auto& rule : record.policy.routingRules) {
                auto entry = Json::array({static_cast<unsigned>(rule.action), rule.domains, rule.ips});
                if (rule.network != RoutingRuleNetwork::Any) entry.push_back(static_cast<unsigned>(rule.network));
                rules.push_back(std::move(entry));
            }
            encoded["routing_rules"] = Json::array({static_cast<unsigned>(record.policy.routingFinal), std::move(rules)});
        }
        auto text = encoded.dump();
        if (text.size() > MaximumWindowsInversePolicyBytes) return {};
        return text;
    } catch (...) { return {}; }
}

std::optional<WindowsInversePolicyRecord> decodeWindowsInversePolicyRecord(const std::string_view text) noexcept
{
    try {
        if (text.empty() || text.size() > MaximumWindowsInversePolicyBytes) return {};
        const auto value = Json::parse(text);
        if (!value.is_object() || !value.contains("schema") ||
            !boundedUnsigned(value.at("schema"), 3U) || value.at("schema") == 0U ||
            value.size() != (value.at("schema") == 1U ? 7U : value.at("schema") == 2U ? 9U : 10U) ||
            !value.contains("mode") || !boundedUnsigned(value.at("mode"), 2U) ||
            !value.contains("principal") || !value.contains("ipv4") || !value.at("ipv4").is_array() ||
            value.at("ipv4").size() > MaximumSplitTunnelPrefixes ||
            !value.contains("ipv6") || !value.at("ipv6").is_array() ||
            value.at("ipv6").size() > MaximumSplitTunnelPrefixes ||
            !value.contains("domains") || !value.at("domains").is_array() ||
            value.at("domains").size() > MaximumSplitTunnelDomains ||
            !value.contains("learned") || !value.at("learned").is_array() ||
            value.at("learned").size() > MaximumWindowsInverseLearnedPrefixes) return {};
        WindowsInversePolicyRecord record;
        if (value.at("schema") != 1U) {
            if (!value.contains("applications_mode") || !boundedUnsigned(value.at("applications_mode"), 2U) ||
                !value.contains("executables") || !value.at("executables").is_array() ||
                value.at("executables").size() > 100U) return {};
            record.policy.applicationsMode = static_cast<SplitTunnelMode>(value.at("applications_mode").get<unsigned>());
            for (const auto& executable : value.at("executables")) {
                if (!executable.is_string() || executable.get_ref<const std::string&>().size() > 4096U) return {};
                record.policy.executables.push_back(executable.get<std::string>());
            }
        }
        if (value.at("schema") == 3U && !readRoutingRules(value.at("routing_rules"), record.policy)) return {};
        if (!unhex(value.at("principal"), record.principal)) return {};
        record.policy.mode = static_cast<SplitTunnelMode>(value.at("mode").get<unsigned>());
        for (const auto& prefix : value.at("ipv4")) {
            if (!prefix.is_array() || prefix.size() != 2U || !boundedUnsigned(prefix[0], 0xffffffffULL) ||
                !boundedUnsigned(prefix[1], 32U)) return {};
            record.policy.prefixes.push_back({prefix[0].get<std::uint32_t>(), prefix[1].get<std::uint8_t>()});
        }
        for (const auto& prefix : value.at("ipv6")) {
            SplitTunnelIpv6Prefix parsed;
            if (!prefix.is_array() || prefix.size() != 2U || !unhex(prefix[0], parsed.address) ||
                !boundedUnsigned(prefix[1], 128U)) return {};
            parsed.length = prefix[1].get<std::uint8_t>(); record.policy.ipv6Prefixes.push_back(parsed);
        }
        for (const auto& domain : value.at("domains")) {
            if (!domain.is_string() || domain.get_ref<const std::string&>().size() > MaximumSplitTunnelDomainBytes) return {};
            record.policy.domains.push_back(domain.get<std::string>());
        }
        for (const auto& prefix : value.at("learned")) {
            WireGuardIpPrefix parsed;
            if (!prefix.is_array() || prefix.size() != 3U || !boundedUnsigned(prefix[0], 6U) ||
                !unhex(prefix[1], parsed.address.bytes) || !boundedUnsigned(prefix[2], 128U)) return {};
            parsed.address.family = static_cast<WireGuardAddressFamily>(prefix[0].get<unsigned>());
            parsed.prefixLength = prefix[2].get<std::uint8_t>(); record.learned.push_back(parsed);
        }
        return validRecord(record) ? std::optional(std::move(record)) : std::nullopt;
    } catch (...) { return {}; }
}

WindowsInversePolicyService::WindowsInversePolicyService(std::shared_ptr<SplitTunnelPolicyStore> policy,
    std::shared_ptr<IWindowsInversePolicyState> state, WindowsInversePolicyOperations operations)
    : policy_(std::move(policy)), state_(std::move(state)), operations_(std::move(operations)) {}

bool releaseWindowsInversePolicyForMaintenance(IWindowsInversePolicyState& state,
    const std::function<bool()>& disarmDns, const std::function<bool()>& releaseGuard) noexcept
{
    try {
        if (!disarmDns || !releaseGuard) return false;
        const auto loaded = state.load();
        if (loaded.status == WindowsInversePolicyLoadStatus::Refused ||
            (loaded.status == WindowsInversePolicyLoadStatus::Loaded && !validRecord(loaded.record))) return false;
        auto off = loaded.record;
        off.policy = {}; off.learned.clear();
        return state.save(off) && disarmDns() && releaseGuard();
    } catch (...) { return false; }
}

bool WindowsInversePolicyService::configureDnsLocked(const SplitTunnelPolicy& policy, const bool force)
{
    const auto selected = operations_.dnsConnectionAvailable && !operations_.dnsConnectionAvailable()
        ? SplitTunnelPolicy{} : policy;
    if (!force && configuredDnsPolicy_ && *configuredDnsPolicy_ == selected) return true;
    dnsCleanupComplete_.store(false, std::memory_order_release);
    configuredDnsPolicy_.reset();
    if (!operations_.configureDns(selected)) { configuredDnsPolicy_.reset(); return false; }
    configuredDnsPolicy_ = selected;
    dnsCleanupComplete_.store(!selected.routingRulesEnabled &&
        (selected.mode == SplitTunnelMode::Off || selected.domains.empty()), std::memory_order_release);
    return true;
}

bool WindowsInversePolicyService::activateLocked()
{
    healthy_ = false;
    activationFailureReason_ = 0U;
    if (record_.policy.mode == SplitTunnelMode::Off) {
        // Withdraw suffix steering while the previous selected guard remains
        // installed. A failed DNS disarm cannot silently release protection.
        if (!configureDnsLocked(record_.policy, true)) { activationFailureReason_ = 320U; return false; }
        if (operations_.configureApplications && !operations_.configureApplications(record_.policy)) {
            activationFailureReason_ = 321U; return false;
        }
        policy_->set(record_.policy);
        healthy_ = operations_.protect({});
        if (!healthy_) activationFailureReason_ = 322U;
        if (healthy_) staged_ = false;
        return healthy_;
    }
    policy_->set(record_.policy);
    // Protect first, then enable suffix DNS; no learned answer may escape the
    // DNS callback unless the same persisted record is protected natively.
    const bool applicationsProtected = operations_.configureApplications
        ? operations_.configureApplications(record_.policy) : record_.policy.applicationsMode == SplitTunnelMode::Off;
    if (!applicationsProtected) { activationFailureReason_ = 323U; return false; }
    if (!operations_.protect(record_.learned)) { activationFailureReason_ = 324U; return false; }
    if (!configureDnsLocked(record_.policy)) { activationFailureReason_ = 325U; return false; }
    healthy_ = true; staged_ = false;
    return true;
}

bool WindowsInversePolicyService::restoreDormantLocked()
{
    // Cleanup can finish while a stopped policy is dormant. Reporting this as
    // failed recovery would prevent Connect reaching the only path allowed to
    // reset interruption and activate the new selectors. Readiness remains
    // false: success here proves only recovery/staging, never publication.
    healthy_ = false; staged_ = true;
    if (!configureDnsLocked({}, true)) {
        activationFailureReason_ = 320U; return recordInverseRecoveryFailure(320U);
    }
    policy_->set(record_.policy);
    if (operations_.stageDormantPolicy && !operations_.stageDormantPolicy(record_.policy, record_.learned)) {
        activationFailureReason_ = 326U; return recordInverseRecoveryFailure(326U);
    }
    return true;
}

bool WindowsInversePolicyService::restore() noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        if (!policy_ || !state_ || !operations_.protect || !operations_.configureDns || !operations_.noOrphanDns)
            return recordInverseRecoveryFailure(327U);
        if (restored_) {
            if (operations_.dormantStagingAllowed && operations_.dormantStagingAllowed()) return restoreDormantLocked();
            return healthy_ || activateLocked() || recordInverseRecoveryFailure(activationFailureReason_);
        }
        const auto loaded = state_->load();
        if (loaded.status == WindowsInversePolicyLoadStatus::Refused) return recordInverseRecoveryFailure(328U);
        if (loaded.status == WindowsInversePolicyLoadStatus::Missing) {
            // Missing is fresh, not an implicit release of durable WFP/NRPT.
            healthy_ = operations_.noOrphanDns(); restored_ = healthy_;
            return healthy_ || recordInverseRecoveryFailure(329U);
        }
        if (!validRecord(loaded.record)) return recordInverseRecoveryFailure(330U);
        record_ = loaded.record; restored_ = true;
        if (operations_.dormantStagingAllowed && operations_.dormantStagingAllowed()) return restoreDormantLocked();
        return activateLocked() || recordInverseRecoveryFailure(activationFailureReason_);
    } catch (...) { return recordInverseRecoveryFailure(313U); }
}

LocalAgentError WindowsInversePolicyService::validateConnectionPolicy(const AuthenticatedDiagnosticActor& actor,
    const SplitTunnelPolicy& policy) noexcept
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::NoIntentPreflight);
    const auto result = [](const unsigned reason, const LocalAgentError error) {
        recordWindowsSplitPolicyResult(LocalAgentCommand::ConnectSession, reason, error); return error;
    };
    try {
        if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope())
            return result(340U, LocalAgentError::AuthenticationRequired);
        if (!isValidSplitTunnelPolicy(policy)) return result(341U, LocalAgentError::InvalidRequest);
        const std::lock_guard lock(mutex_);
        if (!restored_) return result(342U, LocalAgentError::CapabilityUnavailable);
        if (!actor.alive()) return result(340U, LocalAgentError::AuthenticationRequired);
        // Every Connect checks current service-owned durable authority. There
        // is no process/timer cache to survive a restart or another policy edit.
        // Non-Off requests keep the existing exact binding in apply(false).
        if (policy != SplitTunnelPolicy{} || record_.policy == SplitTunnelPolicy{})
            return result(343U, LocalAgentError::None);
        if (record_.principal == AuthenticatedDiagnosticActor::OwnerKey{} ||
            record_.principal != actor.principalKey()) return result(344U, LocalAgentError::Rejected);
        return result(345U, LocalAgentError::SplitPolicyRecoveryRequired);
    } catch (...) { return result(346U, LocalAgentError::Unavailable); }
}

bool WindowsInversePolicyService::restoreConnectionPolicy(
    const AuthenticatedDiagnosticActor::OwnerKey& principal, const std::uint64_t authorizationEpoch) noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        if (!restored_ || !policy_ || !state_ || principal == AuthenticatedDiagnosticActor::OwnerKey{} ||
            authorizationEpoch == 0U || (operations_.dormantStagingAllowed && operations_.dormantStagingAllowed())) return false;
        const auto loaded = state_->load();
        if (loaded.status == WindowsInversePolicyLoadStatus::Refused ||
            (loaded.status == WindowsInversePolicyLoadStatus::Loaded &&
                (!validRecord(loaded.record) || loaded.record != record_)) ||
            (loaded.status == WindowsInversePolicyLoadStatus::Missing && record_.policy != SplitTunnelPolicy{})) return false;
        if (record_.policy != SplitTunnelPolicy{} && record_.principal != principal) return false;
        if (policy_->snapshot() != record_.policy) return false;
        // Activation is still disconnected: configureDnsLocked must keep NRPT
        // off until the active binding appears. The caller separately owns the
        // captured DNS answer epoch, so this method cannot revoke a newer Stop.
        if (!activateLocked()) return false;
        return policy_->bindConnection(record_.policy, principal, authorizationEpoch);
    } catch (...) { return false; }
}

LocalAgentError WindowsInversePolicyService::apply(const AuthenticatedDiagnosticActor& actor,
    const SplitTunnelPolicy& policy, const bool explicitPolicyUpdate,
    const LiveRoutingRulesApply& applyLiveRules, const LiveApplicationPolicyApply& applyLiveApplications) noexcept
{
    const auto command = explicitPolicyUpdate ? LocalAgentCommand::SetSplitTunnelPolicy : LocalAgentCommand::ConnectSession;
    const auto result = [command](const unsigned reason, const LocalAgentError error) {
        recordWindowsSplitPolicyResult(command, reason, error); return error;
    };
    try {
        if (!actor.alive() || !actor.hasProtectionScope()) return result(300U, LocalAgentError::AuthenticationRequired);
        if (!isValidSplitTunnelPolicy(policy)) return result(301U, LocalAgentError::InvalidRequest);
        const std::lock_guard lock(mutex_);
        if (!restored_) return result(302U, LocalAgentError::CapabilityUnavailable);
        const bool retained = record_.policy.mode == SplitTunnelMode::Include || !record_.policy.domains.empty() ||
            record_.policy.applicationsMode != SplitTunnelMode::Off || record_.policy.routingRulesEnabled;
        if (retained && actor.principalKey() != record_.principal)
            return result(303U, LocalAgentError::Rejected);
        if (!explicitPolicyUpdate && retained && policy != record_.policy)
            return result(304U, LocalAgentError::Rejected);
        const bool dormant = operations_.dormantStagingAllowed && operations_.dormantStagingAllowed();
        if (!healthy_ && record_.principal != AuthenticatedDiagnosticActor::OwnerKey{} &&
            actor.principalKey() != record_.principal) return result(307U, LocalAgentError::Rejected);
        if (!explicitPolicyUpdate) {
            // Connect is a binding check, never a preference edit. Otherwise
            // replaying an older Connect idempotency key could replace a later
            // explicit Set or re-enable a policy after its explicit Off.
            if ((policy.mode == SplitTunnelMode::Include || !policy.domains.empty() || policy.routingRulesEnabled ||
                    policy.applicationsMode != SplitTunnelMode::Off) &&
                record_.policy != policy) return result(305U, LocalAgentError::Rejected);
            if (policy.mode == SplitTunnelMode::Exclude && record_.policy.mode == SplitTunnelMode::Include)
                return result(306U, LocalAgentError::Rejected);
            // The coordinator resets the native interruption and begins the
            // new connection before this binding check. A durable staging
            // acknowledgement itself never grants native activation authority.
            if ((staged_ || (!healthy_ && record_.policy == SplitTunnelPolicy{})) && policy == record_.policy) {
                if (dormant) return result(315U, LocalAgentError::Unavailable);
                if (!actor.alive()) return result(310U, LocalAgentError::AuthenticationRequired);
                if (!activateLocked()) return result(activationFailureReason_ ? activationFailureReason_ : 312U,
                    LocalAgentError::Unavailable);
            } else if (healthy_ && !dormant && !policy.executables.empty()) {
                // A cold reconnect can follow an app update without a prior
                // owner Stop. Refresh exact image IDs under the already
                // admitted paths, without changing their durable authority.
                if (!actor.alive()) return result(310U, LocalAgentError::AuthenticationRequired);
                if (!operations_.configureApplications || !operations_.configureApplications(record_.policy))
                    return result(323U, LocalAgentError::Unavailable);
                if (!operations_.protect(record_.learned)) {
                    healthy_ = false;
                    staged_ = true;
                    return result(324U, LocalAgentError::Unavailable);
                }
            }
            return healthy_ ? LocalAgentError::None : result(314U, LocalAgentError::Unavailable);
        }
        if (dormant && record_.principal != AuthenticatedDiagnosticActor::OwnerKey{} &&
            actor.principalKey() != record_.principal) return result(318U, LocalAgentError::Rejected);
        if (policy == SplitTunnelPolicy{} && record_.policy == SplitTunnelPolicy{}) {
            // A durable Off is already the requested preference even if a
            // failed maintenance release left DNS/WFP debt. DNS cleanup is
            // required even while disconnected; it never releases WFP debt.
            if (!actor.alive()) return result(310U, LocalAgentError::AuthenticationRequired);
            if (record_.principal != actor.principalKey()) {
                auto next = record_; next.principal = actor.principalKey();
                if (!state_->save(next)) return result(311U, LocalAgentError::Unavailable);
                record_ = std::move(next);
            }
            (void)policy_->bindConnection(policy, actor.principalKey(), actor.authorizationEpoch());
            if (!configureDnsLocked({}, true)) return result(320U, LocalAgentError::Unavailable);
            if (dormant && operations_.stageDormantPolicy) {
                try {
                    if (!operations_.stageDormantPolicy(policy, {})) (void)result(326U, LocalAgentError::Unavailable);
                } catch (...) { (void)result(326U, LocalAgentError::Unavailable); }
            }
            return result(317U, LocalAgentError::None);
        }
        const auto current = policy_->snapshot();
        const bool activeApplicationMode = !dormant && applyLiveApplications && current.applicationsMode != SplitTunnelMode::Off;
        if (activeApplicationMode && policy == current && operations_.modeChangeAllowed && !operations_.modeChangeAllowed()) {
            // A retry after a lost response must not re-enter disconnected
            // activation or reinstall active per-app guards.
            if (!policy_->matchesConnection(current, actor.principalKey(), actor.authorizationEpoch()))
                return result(303U, LocalAgentError::Rejected);
            return result(330U, healthy_ && current == record_.policy ? LocalAgentError::None : LocalAgentError::Unavailable);
        }
        const bool applicationsOnly = activeApplicationMode &&
            policy.applicationsMode == current.applicationsMode && policy.mode == current.mode &&
            policy.executables != current.executables && policy.prefixes == current.prefixes &&
            policy.ipv6Prefixes == current.ipv6Prefixes && policy.domains == current.domains &&
            policy.routingRulesEnabled == current.routingRulesEnabled && policy.routingFinal == current.routingFinal &&
            policy.routingRules == current.routingRules;
        const bool rulesOnly = applyLiveRules && (current.routingRulesEnabled || policy.routingRulesEnabled) &&
            current.mode == current.applicationsMode && policy.mode == current.mode &&
            policy.applicationsMode == current.applicationsMode && policy.executables == current.executables &&
            current.prefixes.empty() && current.ipv6Prefixes.empty() && current.domains.empty() &&
            policy.prefixes.empty() && policy.ipv6Prefixes.empty() && policy.domains.empty();
        if (!dormant && (applicationsOnly || rulesOnly)) {
            const auto ownership = policy_->connectionOwnership(actor.principalKey(), actor.authorizationEpoch());
            if (ownership && !*ownership) return result(303U, LocalAgentError::Rejected);
            if (rulesOnly || ownership.value_or(false)) {
                if (applicationsOnly && (!healthy_ || current != record_.policy))
                    return result(330U, LocalAgentError::Unavailable);
                auto next = WindowsInversePolicyRecord{actor.principalKey(), policy,
                    applicationsOnly ? record_.learned : std::vector<WireGuardIpPrefix>{}};
                auto binding = policy;
                auto dnsExecutables = applicationsOnly && configuredDnsPolicy_ && *configuredDnsPolicy_ == current
                    ? std::optional{policy.executables} : std::nullopt;
                bool commitAttempted = false;
                bool committed = false;
                bool authorityUncertain = false;
                const auto verifyPrevious = [&]() noexcept {
                    try {
                        const auto observed = state_->load();
                        return (observed.status == WindowsInversePolicyLoadStatus::Loaded && observed.record == record_) ||
                            (observed.status == WindowsInversePolicyLoadStatus::Missing && record_ == WindowsInversePolicyRecord{});
                    } catch (...) { return false; }
                };
                const auto restorePrevious = [&]() noexcept {
                    if (verifyPrevious()) return true;
                    try { if (state_->save(record_)) return true; } catch (...) {}
                    return verifyPrevious();
                };
                const auto eligibleToCommit = [&] {
                    if (!actor.alive() || localAgentResponseWait(std::chrono::milliseconds{1}).count() == 0) return false;
                    return !applicationsOnly || ((!operations_.dormantStagingAllowed || !operations_.dormantStagingAllowed()) &&
                        policy_->matchesConnection(current, actor.principalKey(), actor.authorizationEpoch()));
                };
                const auto commit = [&] {
                    if (std::exchange(commitAttempted, true) || !eligibleToCommit()) return false;
                    try {
                        // The writer can replace the record and then fail its
                        // readback. A changed binding or owner lifetime during
                        // the write also requires restoring the exact old record.
                        if (!state_->save(next) || !eligibleToCommit() ||
                            !(ownership.value_or(false)
                                ? policy_->replaceConnection(current, std::move(binding), actor.principalKey(), actor.authorizationEpoch())
                                : policy_->bindConnection(std::move(binding), actor.principalKey(), actor.authorizationEpoch()))) {
                            authorityUncertain = !restorePrevious();
                            return false;
                        }
                    } catch (...) {
                        authorityUncertain = !restorePrevious();
                        return false;
                    }
                    committed = true;
                    return true;
                };
                const auto rollbackAuthority = [&]() noexcept {
                    if (!committed) return !authorityUncertain;
                    const bool restored = restorePrevious();
                    bool rebound = false;
                    try {
                        rebound = policy_->replaceConnection(policy, current, actor.principalKey(), actor.authorizationEpoch());
                    } catch (...) {}
                    authorityUncertain = !restored || !rebound;
                    committed = false;
                    return !authorityUncertain;
                };
                auto live = std::optional<LocalAgentError>{};
                try {
                    live = applicationsOnly ? applyLiveApplications(current, policy, commit, rollbackAuthority)
                        : applyLiveRules(current, policy, commit);
                } catch (...) {
                    live = LocalAgentError::RoutingRulesRollbackFailed;
                }
                if (live || commitAttempted) {
                    auto error = live.value_or(LocalAgentError::RoutingRulesApplyFailed);
                    if (authorityUncertain || (committed && error != LocalAgentError::None))
                        error = LocalAgentError::RoutingRulesRollbackFailed;
                    if (applicationsOnly && !committed && error == LocalAgentError::None)
                        error = LocalAgentError::RoutingRulesApplyFailed;
                    if (committed && error == LocalAgentError::None) {
                        record_ = std::move(next);
                        if (dnsExecutables) configuredDnsPolicy_->executables = std::move(*dnsExecutables);
                        else if (!applicationsOnly) configuredDnsPolicy_.reset();
                    }
                    if (error == LocalAgentError::RoutingRulesRollbackFailed) healthy_ = false;
                    return result(applicationsOnly ? 330U : 329U, error);
                }
            }
        }
        if ((policy.mode != current.mode || policy.applicationsMode != current.applicationsMode ||
                policy.executables != current.executables || policy.routingRulesEnabled != current.routingRulesEnabled ||
                policy.routingFinal != current.routingFinal || policy.routingRules != current.routingRules) &&
            !dormant && operations_.modeChangeAllowed &&
            !operations_.modeChangeAllowed()) return result(308U, LocalAgentError::Rejected);
        if (policy.mode == SplitTunnelMode::Exclude) {
            if (record_.policy.mode == SplitTunnelMode::Include &&
                record_.policy.applicationsMode == SplitTunnelMode::Off && !dormant)
                return result(309U, LocalAgentError::Rejected);
        }
        auto next = record_;
        next.principal = actor.principalKey(); next.policy = policy;
        if (policy.mode != SplitTunnelMode::Include &&
            (policy.mode != SplitTunnelMode::Exclude || policy.domains.empty() || policy != record_.policy)) next.learned.clear();
        if (policy.mode != record_.policy.mode) next.learned.clear();
        if (!actor.alive()) return result(310U, LocalAgentError::AuthenticationRequired);
        if (!state_->save(next)) return result(311U, LocalAgentError::Unavailable);
        // Once durable, this is the recovery authority even if native work
        // fails. Same-owner Off acknowledgement never substitutes for cleanup.
        record_ = std::move(next);
        if (dormant) {
            policy_->set(record_.policy);
            staged_ = true; healthy_ = false;
            if (!configureDnsLocked({}, true)) return result(320U, LocalAgentError::Unavailable);
            if (operations_.stageDormantPolicy && !operations_.stageDormantPolicy(record_.policy, record_.learned))
                return result(326U, LocalAgentError::Unavailable);
            return result(316U, LocalAgentError::None);
        }
        return activateLocked() ? LocalAgentError::None :
            result(activationFailureReason_ ? activationFailureReason_ : 312U, LocalAgentError::Unavailable);
    } catch (...) { return result(313U, LocalAgentError::Unavailable); }
}

bool WindowsInversePolicyService::learn(const std::vector<WireGuardIpPrefix>& prefixes) noexcept
{
    const auto refused = [](const unsigned stage) {
        windowsInverseDnsSetPublicationFailure(stage); return false;
    };
    try {
        std::unique_lock lock(mutex_, std::try_to_lock);
        if (!lock.owns_lock() || !restored_ || !healthy_ ||
            (operations_.dnsConnectionAvailable && !operations_.dnsConnectionAvailable()) ||
            (record_.policy.mode != SplitTunnelMode::Include &&
                (record_.policy.mode != SplitTunnelMode::Exclude || record_.policy.domains.empty())) ||
            prefixes.size() > MaximumWindowsInverseLearnedPrefixes) return refused(31U);
        auto next = record_;
        for (const auto& prefix : prefixes) {
            if (!validLearned(prefix)) return refused(32U);
            if (std::ranges::find(next.learned, prefix) == next.learned.end()) next.learned.push_back(prefix);
        }
        if (next.learned.size() > MaximumWindowsInverseLearnedPrefixes) return refused(32U);
        if (!validRecord(next)) return refused(32U);
        if (next != record_) {
            if (!state_->save(next)) return refused(33U);
            record_ = std::move(next);
        }
        // A failed route/guard update rejects this answer but retains durable
        // selectors for a later retry; it never authorizes a direct fallback.
        windowsInverseDnsSetPublicationFailure(35U);
        return operations_.publishLearned ? operations_.publishLearned(record_.learned) : operations_.protect(record_.learned);
    } catch (...) { return refused(34U); }
}

bool WindowsInversePolicyService::synchronizeDns() noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        return operations_.configureDns && configureDnsLocked(healthy_ ? record_.policy : SplitTunnelPolicy{});
    } catch (...) { return false; }
}

bool WindowsInversePolicyService::suspendDns() noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        return operations_.configureDns && configureDnsLocked({});
    } catch (...) { return false; }
}

bool WindowsInversePolicyService::ready() const noexcept
{ try { const std::lock_guard lock(mutex_); return restored_ && healthy_; } catch (...) { return false; } }

WindowsInversePolicyRecord WindowsInversePolicyService::snapshot() const
{ const std::lock_guard lock(mutex_); return record_; }

#ifdef _WIN32
namespace {
WindowsInversePolicyLoad readInversePolicyFile(const std::filesystem::path& path)
{
    const auto parent = holdWindowsProtectedPath(path.parent_path(), true);
    if (!parent) return windowsPrivateMissingPathIsSafe(path)
        ? WindowsInversePolicyLoad{WindowsInversePolicyLoadStatus::Missing, {}} : WindowsInversePolicyLoad{};
    HANDLE file = openWindowsStateFileForRead(path);
    if (file == INVALID_HANDLE_VALUE) {
        return GetLastError() == ERROR_FILE_NOT_FOUND && windowsPrivateMissingPathIsSafe(path)
            ? WindowsInversePolicyLoad{WindowsInversePolicyLoadStatus::Missing, {}} : WindowsInversePolicyLoad{};
    }
    struct Close { HANDLE file; ~Close() { CloseHandle(file); } } close{file};
    BY_HANDLE_FILE_INFORMATION info{}; LARGE_INTEGER length{};
    if (!validWindowsPrivateHandle(file, false) || !GetFileInformationByHandle(file, &info) ||
        info.nNumberOfLinks != 1U || !GetFileSizeEx(file, &length) || length.QuadPart <= 0 ||
        length.QuadPart > static_cast<LONGLONG>(MaximumWindowsInversePolicyBytes)) return {};
    std::string text(static_cast<std::size_t>(length.QuadPart), '\0'); DWORD read{};
    if (!ReadFile(file, text.data(), static_cast<DWORD>(text.size()), &read, nullptr) || read != text.size()) return {};
    LARGE_INTEGER after{}; if (!GetFileSizeEx(file, &after) || after.QuadPart != length.QuadPart) return {};
    auto decoded = decodeWindowsInversePolicyRecord(text);
    return decoded ? WindowsInversePolicyLoad{WindowsInversePolicyLoadStatus::Loaded, std::move(*decoded)} : WindowsInversePolicyLoad{};
}

class NativeInversePolicyState final : public IWindowsInversePolicyState {
public:
    explicit NativeInversePolicyState(std::filesystem::path identity)
        : directory_(std::move(identity) / L"inverse-sites"), path_(directory_ / L"policy-v1.json") {}
    ~NativeInversePolicyState() override
    {
        if (lock_ != INVALID_HANDLE_VALUE) {
            OVERLAPPED position{}; (void)UnlockFileEx(lock_, 0U, MAXDWORD, MAXDWORD, &position); CloseHandle(lock_);
        }
    }
    WindowsInversePolicyLoad load() override
    {
        if (!holdLock()) return {};
        return readInversePolicyFile(path_);
    }
    bool save(const WindowsInversePolicyRecord& record) override
    {
        const auto text = encodeWindowsInversePolicyRecord(record);
        if (!text || !holdLock()) return false;
        return writeWindowsSystemPrivateBlobAtomic(path_, std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(text->data()), text->size()));
    }
private:
    bool holdLock()
    {
        if (lock_ != INVALID_HANDLE_VALUE) return true;
        if (!ensureWindowsPrivateStateDirectory(directory_)) return false;
        lock_ = openWindowsPrivateLock(directory_ / L".policy-v1.lock", parent_);
        if (lock_ == INVALID_HANDLE_VALUE) return false;
        OVERLAPPED position{};
        if (LockFileEx(lock_, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0U, MAXDWORD, MAXDWORD, &position)) return true;
        CloseHandle(lock_); lock_ = INVALID_HANDLE_VALUE; parent_.reset(); return false;
    }
    std::filesystem::path directory_, path_;
    std::shared_ptr<void> parent_;
    HANDLE lock_{INVALID_HANDLE_VALUE};
};
}
std::shared_ptr<IWindowsInversePolicyState> makeWindowsInversePolicyState(const std::filesystem::path& identity)
{ return std::make_shared<NativeInversePolicyState>(identity); }
WindowsInversePolicyLoad readWindowsInversePolicyStateSnapshot(const std::filesystem::path& identity) noexcept
{
    try { return readInversePolicyFile(identity / L"inverse-sites" / L"policy-v1.json"); }
    catch (...) { return {}; }
}
#endif

} // namespace devour::agent
