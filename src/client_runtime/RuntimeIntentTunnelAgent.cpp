#include "client_runtime/RuntimeIntentTunnelAgent.h"

#include <stdexcept>
#include <utility>

namespace devour::client_runtime {
namespace {
constexpr const char* Revoked = "runtime_intent_revoked";
constexpr const char* Unknown = "runtime_intent_outcome_unknown";
constexpr const char* TargetUnavailable = "runtime_intent_target_unavailable";

// These are explicit terminal refusals from the agent contract. An arbitrary
// error string, lost transport response, or retained handle is not such proof.
bool knownTerminalRefusal(const std::string_view error) noexcept
{
    return error == "engine_start_failure" || error == "configuration_failure" ||
        error == "unsupported_protocol" || error == "invalid_configuration" ||
        error == "connect_failed" || error == "standby_unsupported" ||
        error == "active_awg_standby_unsupported" ||
        error == "concurrent_tunnels_unsupported" || error == "tunnel_limit_reached" ||
        error == "application_split_protocol_unavailable" ||
        error == "application_split_amneziawg_unsupported";
}

RuntimeNativeOutcome prepareOutcome(const failover::TunnelPrepareResult& result) noexcept
{
    if (result.prepared()) return RuntimeNativeOutcome::Succeeded;
    if (!result.awaitingConfirmation && result.handle == failover::InvalidTunnelHandle &&
        knownTerminalRefusal(result.errorCode)) return RuntimeNativeOutcome::Failed;
    return RuntimeNativeOutcome::OutcomeUnknown;
}

RuntimeNativeOutcome invokeOutcome(const bool invoked, const bool owned) noexcept
{
    if (!invoked) return RuntimeNativeOutcome::Failed;
    return owned ? RuntimeNativeOutcome::Succeeded : RuntimeNativeOutcome::OutcomeUnknown;
}
}

RuntimeIntentTunnelAgent::RuntimeIntentTunnelAgent(
    std::unique_ptr<failover::IMultiTunnelAgent> inner, Begin begin, Run run)
    : inner_(std::move(inner)), begin_(std::move(begin)), run_(std::move(run))
{
    if (!inner_) throw std::invalid_argument("runtime_intent_missing_agent");
}

bool RuntimeIntentTunnelAgent::run(
    const Permit& permit, const std::function<void()>& mutation) const
{
    bool current = false;
    const auto checkedMutation = [&] {
        try {
            if (!permit.current || !permit.current()) return;
        } catch (...) {
            return;
        }
        current = true;
        mutation();
    };
    if (run_) return run_(checkedMutation) && current;
    checkedMutation();
    return current;
}

RuntimeIntentTunnelAgent::Permit RuntimeIntentTunnelAgent::begin(
    const std::string_view boundary, const failover::Candidate* candidate,
    const bool cleanup) const noexcept
{
    try {
        return begin_ ? begin_(boundary, candidate, cleanup) : Permit{};
    } catch (...) {
        return {};
    }
}

bool RuntimeIntentTunnelAgent::complete(
    const Permit& permit, const RuntimeNativeOutcome outcome) noexcept
{
    try {
        return permit.completion && permit.completion(outcome);
    } catch (...) {
        return false;
    }
}

std::optional<failover::Candidate> RuntimeIntentTunnelAgent::candidateForHandle(
    const failover::TunnelHandle handle) const noexcept
{
    if (handle == failover::InvalidTunnelHandle) return std::nullopt;
    try {
        std::optional<failover::Candidate> result;
        for (const auto& descriptor : inner_->tunnels()) {
            if (descriptor.handle != handle) continue;
            if (result || descriptor.candidateId.empty()) return std::nullopt;
            result = failover::Candidate{.id = descriptor.candidateId};
        }
        return result;
    } catch (...) {
        return std::nullopt;
    }
}

failover::TunnelAgentCapabilities RuntimeIntentTunnelAgent::capabilities() const
{
    return inner_->capabilities();
}

failover::CandidatePreference RuntimeIntentTunnelAgent::candidatePreference(
    const failover::Candidate& candidate) const
{
    return inner_->candidatePreference(candidate);
}

failover::TunnelPrepareResult RuntimeIntentTunnelAgent::prepareGuarded(
    const failover::Candidate& candidate, const std::string_view boundary, const Prepare prepare)
{
    const auto completion = begin(boundary, &candidate, false);
    if (!completion) return failover::TunnelPrepareResult::failure(Revoked);

    failover::TunnelPrepareResult result;
    bool invoked = false;
    bool owned = false;
    try {
        owned = run(completion, [&] {
            invoked = true;
            result = (inner_.get()->*prepare)(candidate);
        });
    } catch (...) {
        (void)complete(completion, RuntimeNativeOutcome::OutcomeUnknown);
        throw;
    }
    const auto outcome = !invoked ? RuntimeNativeOutcome::Failed :
        (!owned ? RuntimeNativeOutcome::OutcomeUnknown : prepareOutcome(result));
    const bool published = complete(completion, outcome);
    if (!invoked) return failover::TunnelPrepareResult::failure(Revoked);
    if (outcome == RuntimeNativeOutcome::OutcomeUnknown || !published) {
        // Native prepare can own a handle even when the reply/publication was
        // lost. Never turn that into an empty slot or a failed candidate.
        return failover::TunnelPrepareResult::pending(result.handle,
            result.candidateId.empty() ? candidate.id : result.candidateId, Unknown);
    }
    return result;
}

failover::TunnelPrepareResult RuntimeIntentTunnelAgent::prepare(
    const failover::Candidate& candidate)
{
    return prepareGuarded(candidate, "prepare", &failover::IMultiTunnelAgent::prepare);
}

failover::TunnelPrepareResult RuntimeIntentTunnelAgent::prepareForRecovery(
    const failover::Candidate& candidate)
{
    return prepareGuarded(candidate, "prepare", &failover::IMultiTunnelAgent::prepareForRecovery);
}

failover::StandbySupportStatus RuntimeIntentTunnelAgent::standbySupport(
    const failover::Candidate& candidate) const
{
    return inner_->standbySupport(candidate);
}

failover::ServiceStandbyDiscovery RuntimeIntentTunnelAgent::discoverServiceStandby()
{
    return inner_->discoverServiceStandby();
}

failover::TunnelPrepareResult RuntimeIntentTunnelAgent::prepareStandby(
    const failover::Candidate& candidate)
{
    return prepareGuarded(candidate, "prepare_standby", &failover::IMultiTunnelAgent::prepareStandby);
}

failover::TunnelPromotionResult RuntimeIntentTunnelAgent::promoteStandby(
    const failover::TunnelHandle expectedActiveHandle,
    const failover::TunnelHandle reserveHandle)
{
    const auto candidate = candidateForHandle(reserveHandle);
    if (!candidate) return {.promoted = false, .errorCode = TargetUnavailable};
    const auto completion = begin("promote_standby", &*candidate, false);
    if (!completion) return {.promoted = false, .errorCode = Revoked};
    failover::TunnelPromotionResult result;
    bool invoked = false;
    bool owned = false;
    try {
        owned = run(completion, [&] {
            const auto currentCandidate = candidateForHandle(reserveHandle);
            if (!currentCandidate || currentCandidate->id != candidate->id) return;
            invoked = true;
            result = inner_->promoteStandby(expectedActiveHandle, reserveHandle);
        });
    } catch (...) {
        (void)complete(completion, RuntimeNativeOutcome::OutcomeUnknown);
        throw;
    }
    const auto outcome = !invoked ? RuntimeNativeOutcome::Failed :
        (!owned ? RuntimeNativeOutcome::OutcomeUnknown :
            (result.promoted ? RuntimeNativeOutcome::Succeeded :
                (knownTerminalRefusal(result.errorCode) ? RuntimeNativeOutcome::Failed :
                    RuntimeNativeOutcome::OutcomeUnknown)));
    const bool published = complete(completion, outcome);
    if (!invoked) return {.promoted = false, .errorCode = Revoked};
    if (outcome == RuntimeNativeOutcome::OutcomeUnknown || !published) {
        // An ambiguous promotion proves neither old-active retention nor a
        // protected terminal; the observer must reconcile exact receipts.
        return {.promoted = false, .errorCode = Unknown};
    }
    return result;
}

bool RuntimeIntentTunnelAgent::activate(const failover::TunnelHandle handle)
{
    const auto candidate = candidateForHandle(handle);
    if (!candidate) return false;
    const auto completion = begin("activate", &*candidate, false);
    if (!completion) return false;
    bool succeeded = false;
    bool invoked = false;
    bool owned = false;
    try {
        owned = run(completion, [&] {
            const auto currentCandidate = candidateForHandle(handle);
            if (!currentCandidate || currentCandidate->id != candidate->id) return;
            invoked = true;
            succeeded = inner_->activate(handle);
        });
    } catch (...) {
        (void)complete(completion, RuntimeNativeOutcome::OutcomeUnknown);
        throw;
    }
    const auto outcome = !invoked ? RuntimeNativeOutcome::Failed :
        (owned && succeeded ? RuntimeNativeOutcome::Succeeded : RuntimeNativeOutcome::OutcomeUnknown);
    return complete(completion, outcome) && owned && succeeded;
}

std::optional<bool> RuntimeIntentTunnelAgent::tryActivateLocally(
    const failover::TunnelHandle)
{
    return std::nullopt;
}

void RuntimeIntentTunnelAgent::drain(const failover::TunnelHandle handle)
{
    const auto completion = begin("drain", nullptr, true);
    if (!completion) throw std::runtime_error(Revoked);
    bool invoked = false;
    bool owned = false;
    try {
        owned = run(completion, [&] { invoked = true; inner_->drain(handle); });
    } catch (...) {
        (void)complete(completion, RuntimeNativeOutcome::OutcomeUnknown);
        throw;
    }
    const bool published = complete(completion, invokeOutcome(invoked, owned));
    if (!invoked) throw std::runtime_error(Revoked);
    if (!owned || !published) throw std::runtime_error(Unknown);
}

void RuntimeIntentTunnelAgent::destroy(const failover::TunnelHandle handle)
{
    (void)destroyGuarded(handle, false);
}

bool RuntimeIntentTunnelAgent::destroyForRecovery(const failover::TunnelHandle handle)
{
    return destroyGuarded(handle, true);
}

bool RuntimeIntentTunnelAgent::destroyGuarded(const failover::TunnelHandle handle, const bool recovery)
{
    const auto completion = begin("destroy", nullptr, true);
    if (!completion) throw std::runtime_error(Revoked);
    bool invoked = false;
    bool owned = false;
    bool handlesAllRoles = false;
    try {
        owned = run(completion, [&] {
            invoked = true;
            if (recovery) handlesAllRoles = inner_->destroyForRecovery(handle);
            else inner_->destroy(handle);
        });
    } catch (...) {
        (void)complete(completion, RuntimeNativeOutcome::OutcomeUnknown);
        throw;
    }
    const bool published = complete(completion, invokeOutcome(invoked, owned));
    if (!invoked) throw std::runtime_error(Revoked);
    if (!owned || !published) throw std::runtime_error(Unknown);
    return handlesAllRoles;
}

bool RuntimeIntentTunnelAgent::dropStandby(const failover::TunnelHandle handle)
{
    const auto completion = begin("drop_standby", nullptr, true);
    if (!completion) return false;
    bool succeeded = false;
    bool invoked = false;
    bool owned = false;
    try {
        owned = run(completion, [&] { invoked = true; succeeded = inner_->dropStandby(handle); });
    } catch (...) {
        (void)complete(completion, RuntimeNativeOutcome::OutcomeUnknown);
        throw;
    }
    const auto outcome = !invoked ? RuntimeNativeOutcome::Failed :
        (owned && succeeded ? RuntimeNativeOutcome::Succeeded : RuntimeNativeOutcome::OutcomeUnknown);
    return complete(completion, outcome) && owned && succeeded;
}

failover::HealthSnapshot RuntimeIntentTunnelAgent::health(
    const failover::TunnelHandle handle)
{
    return inner_->health(handle);
}

failover::PathState RuntimeIntentTunnelAgent::pathState(
    const failover::TunnelHandle handle) const
{
    return inner_->pathState(handle);
}

void RuntimeIntentTunnelAgent::requestStandbyEgressProof(const failover::TunnelHandle handle)
{
    inner_->requestStandbyEgressProof(handle);
}

std::vector<failover::TunnelDescriptor> RuntimeIntentTunnelAgent::tunnels() const
{
    return inner_->tunnels();
}

std::optional<failover::TunnelHandle> RuntimeIntentTunnelAgent::activeTunnel() const
{
    return inner_->activeTunnel();
}

void RuntimeIntentTunnelAgent::enableKillSwitch()
{
    const auto completion = begin("enable_kill_switch", nullptr, false);
    if (!completion) throw std::runtime_error(Revoked);
    bool invoked = false;
    bool owned = false;
    try {
        owned = run(completion, [&] { invoked = true; inner_->enableKillSwitch(); });
    } catch (...) {
        (void)complete(completion, RuntimeNativeOutcome::OutcomeUnknown);
        throw;
    }
    const bool published = complete(completion, invokeOutcome(invoked, owned));
    if (!invoked) throw std::runtime_error(Revoked);
    if (!owned || !published) throw std::runtime_error(Unknown);
}

void RuntimeIntentTunnelAgent::disableKillSwitch()
{
    const auto completion = begin("disable_kill_switch", nullptr, true);
    if (!completion) throw std::runtime_error(Revoked);
    bool invoked = false;
    bool owned = false;
    try {
        owned = run(completion, [&] { invoked = true; inner_->disableKillSwitch(); });
    } catch (...) {
        (void)complete(completion, RuntimeNativeOutcome::OutcomeUnknown);
        throw;
    }
    const bool published = complete(completion, invokeOutcome(invoked, owned));
    if (!invoked) throw std::runtime_error(Revoked);
    if (!owned || !published) throw std::runtime_error(Unknown);
}

bool RuntimeIntentTunnelAgent::isKillSwitchEnabled() const
{
    return inner_->isKillSwitchEnabled();
}

bool RuntimeIntentTunnelAgent::adoptServiceOwnedCleanup(
    const bool retainPrimary, const bool protectedState)
{
    return inner_->adoptServiceOwnedCleanup(retainPrimary, protectedState);
}

} // namespace devour::client_runtime
