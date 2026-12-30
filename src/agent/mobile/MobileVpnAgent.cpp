#include "agent/mobile/MobileVpnAgent.h"
#include "agent/android/AndroidVpnServiceProtocol.h"
#include "agent/mobile/MobileProtocolHandoff.h"
#include "agent/ProtocolDescriptor.h"
#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <stdexcept>
#include <string_view>
#include <utility>
#if defined(__ANDROID__)
#include <android/log.h>
#endif

namespace devour::agent::mobile {
namespace {

// Only fixed categories and numeric state cross the diagnostic boundary.
// Candidate/configuration, endpoint and route capability bytes never do.
void trace(const unsigned code, const char* event,
           const std::string_view reason,
           const MobileVpnPlatformSnapshot& snapshot,
           const unsigned detail = 0U) noexcept
{
#if defined(__ANDROID__)
    __android_log_print(code == 165U || code == 167U ? ANDROID_LOG_WARN : ANDROID_LOG_INFO,
        "DevourVpn", "code=%u event=%s reason=%.*s state=%u status=%u generation=%llu detail=%u",
        code, event, static_cast<int>(reason.size()), reason.data(),
        static_cast<unsigned>(snapshot.state), static_cast<unsigned>(snapshot.error),
        static_cast<unsigned long long>(snapshot.generation), detail);
#else
    static_cast<void>(code); static_cast<void>(event); static_cast<void>(reason);
    static_cast<void>(snapshot); static_cast<void>(detail);
#endif
}

[[nodiscard]] failover::HealthSnapshot awaitingPlatform() noexcept
{
    // The system dialog has no engine telemetry. The platform owns its bounded
    // engine-start deadline after consent, so time spent in the dialog must
    // not exhaust the controller's engine observation grace.
    return {.telemetryAvailable = false, .peerStatisticsAvailable = false};
}

[[nodiscard]] bool acceptedStartState(
    const MobileVpnPlatformState state) noexcept
{
    return state == MobileVpnPlatformState::Starting ||
        state == MobileVpnPlatformState::Active;
}

[[nodiscard]] bool terminalFailureState(
    const MobileVpnPlatformState state) noexcept
{
    return state == MobileVpnPlatformState::Unavailable ||
        state == MobileVpnPlatformState::Revoked ||
        state == MobileVpnPlatformState::Failed;
}

} // namespace

MobileVpnAgent::MobileVpnAgent(
    LocalAgentVpnProfileBinding profile,
    std::unique_ptr<MobileInProcessAgentClient> activationClient,
    std::unique_ptr<IMobileEndpointPreparer> endpointPreparer,
    std::unique_ptr<IMobileVpnPlatformRuntime> platform,
    std::function<std::chrono::steady_clock::time_point()> monotonicNow)
    : profile_(std::move(profile)),
      activationClient_(std::move(activationClient)),
      endpointPreparer_(std::move(endpointPreparer)),
      platform_(std::move(platform)),
      monotonicNow_(monotonicNow ? std::move(monotonicNow)
          : [] { return std::chrono::steady_clock::now(); })
{
    if (profile_.profileId.empty() || profile_.deviceId.empty() ||
        profile_.manifestVersion == 0U || !activationClient_ ||
        !endpointPreparer_ || !platform_) {
        throw std::invalid_argument("invalid mobile VPN agent composition");
    }
    lastSnapshot_ = platform_->snapshot();
}

void MobileVpnAgent::enableKillSwitch()
{
    // Intent only. isKillSwitchEnabled() stays false until the platform
    // reports an owned, traffic-containing system tunnel.
    protectionRequested_ = true;
}

void MobileVpnAgent::disableKillSwitch()
{
    lastSnapshot_ = platform_->snapshot();
    if (lastSnapshot_.state == MobileVpnPlatformState::Ready ||
        lastSnapshot_.state == MobileVpnPlatformState::ConsentRequired ||
        lastSnapshot_.state == MobileVpnPlatformState::Unavailable ||
        lastSnapshot_.state == MobileVpnPlatformState::Failed ||
        lastSnapshot_.state == MobileVpnPlatformState::Revoked) {
        protectionRequested_ = false;
    }
}

bool MobileVpnAgent::isKillSwitchEnabled() const
{
    lastSnapshot_ = platform_->snapshot();
    if (ownedSession_ && (!lastSnapshot_.ownedSession ||
        !matchesProfile(*lastSnapshot_.ownedSession) ||
        ownedSession_->epoch != lastSnapshot_.ownedSession->epoch)) return false;
    if (ownedSession_) ownedSession_ = lastSnapshot_.ownedSession;
    return protectionRequested_ && lastSnapshot_.trafficContained &&
        ((lastSnapshot_.engineRunning && lastSnapshot_.state == MobileVpnPlatformState::Active) ||
         (ownedSession_ && lastSnapshot_.state == MobileVpnPlatformState::Starting));
}

failover::AgentConnectResult MobileVpnAgent::connect(
    const failover::Candidate& candidate)
{
    lastHealthFailure_.clear();
    trace(160U, "connect_begin", "none", lastSnapshot_);
    const auto refuse = [this](const std::string_view reason) {
        trace(165U, "connect_refused", reason, lastSnapshot_);
        return failover::AgentConnectResult::failure(std::string(reason));
    };
    if (!protectionRequested_ || candidate.id.empty() ||
        candidate.entryCode.empty() || candidate.protocol.empty()) {
        return refuse("mobile_invalid_connect_request");
    }
    if (activeSelection_ || pendingConsentCandidate_) {
        const auto& currentId = activeSelection_ ? activeSelection_->candidateId
            : pendingConsentCandidate_->id;
        return refuse(
            currentId == candidate.id
                ? "mobile_already_starting"
                : "mobile_tunnel_busy");
    }

    lastSnapshot_ = platform_->snapshot();
    if (lastSnapshot_.userStopEpoch != 0U) return refuse("mobile_user_stopped");
    if (lastSnapshot_.error == MobileVpnPlatformError::ConsentDenied ||
        lastSnapshot_.state == MobileVpnPlatformState::Revoked) {
        const std::string reason = lastSnapshot_.state == MobileVpnPlatformState::Revoked
            ? "mobile_consent_revoked" : platformErrorCode(lastSnapshot_);
        // Report a user's refusal exactly once to stop automatic recovery.
        // Reset the platform terminal marker for a later explicit Connect;
        // do not launch another system prompt from this rejected attempt.
        static_cast<void>(platform_->stop());
        return refuse(reason);
    }
    if (lastSnapshot_.state == MobileVpnPlatformState::ConsentRequired) {
        lastSnapshot_ = platform_->requestConsent();
        // Already-granted consent can synchronously return Ready. Continue
        // this same tap; do not require a second Connect.
    }
    if (lastSnapshot_.state == MobileVpnPlatformState::ConsentPending) {
        pendingConsentCandidate_ = candidate;
        trace(161U, "consent_wait", "mobile_consent_pending", lastSnapshot_);
        // Accepted asynchronous request. Returning failure here makes the
        // single-tunnel adapter tear down the user's pending Connect.
        return failover::AgentConnectResult::success();
    }
    if (lastSnapshot_.error == MobileVpnPlatformError::ConsentDenied ||
        lastSnapshot_.state == MobileVpnPlatformState::ConsentRequired) {
        return refuse(platformErrorCode(lastSnapshot_));
    }
    if (lastSnapshot_.state == MobileVpnPlatformState::Unavailable) {
        return refuse(platformErrorCode(lastSnapshot_));
    }
    if (lastSnapshot_.state != MobileVpnPlatformState::Ready &&
        lastSnapshot_.state != MobileVpnPlatformState::Failed &&
        lastSnapshot_.state != MobileVpnPlatformState::Unavailable) {
        return refuse("mobile_tunnel_busy");
    }

    return startCandidate(candidate);
}

failover::AgentConnectResult MobileVpnAgent::startCandidate(
    const failover::Candidate& candidate)
{
    trace(162U, "activation_begin", "none", lastSnapshot_);
    reconcileStagedProfile();
    const auto selection = selectionFor(candidate);
    const auto primaryPreparationStarted = monotonicNow_();
    auto activated = activationClient_->activateStagedProfile(
        selection, *endpointPreparer_);
    if (!activated.activated()) {
        const auto reason = std::string("mobile_activation_") +
            std::string(mobileStageProfileActivationErrorCode(
                activated.error));
        trace(167U, "connect_failed", reason, lastSnapshot_,
            static_cast<unsigned>(activated.error));
        return failover::AgentConnectResult::failure(reason);
    }
    trace(163U, "activation_ready", "none", lastSnapshot_);
    // A native engine can stall before its own handshake timer starts. Bound
    // the complete asynchronous startup from here, after consent is granted.
    startDeadline_ = monotonicNow_() + std::chrono::seconds(55);
    if (platform_->supportsServiceFailover()) {
        // Reopen every candidate through production HPKE, recipient, typed
        // configuration, rollback and validity checks. Transfer only bounded
        // mutable memory; durable profile storage stays ciphertext-only.
        auto candidates = serviceCandidates_;
        if (candidates.empty()) candidates.push_back(candidate);
        if (std::ranges::find(candidates, candidate.id, &failover::Candidate::id) == candidates.end() ||
            candidates.size() > android_vpn::protocol::MaximumPreparedPlanCandidates) {
            trace(167U, "connect_failed", "mobile_service_plan_invalid", lastSnapshot_);
            return failover::AgentConnectResult::failure("mobile_service_plan_invalid");
        }
        std::stable_sort(candidates.begin(), candidates.end(), [](const auto& left, const auto& right) {
            return left.priority < right.priority;
        });
        const auto first = std::ranges::find(candidates, candidate.id, &failover::Candidate::id);
        std::rotate(candidates.begin(), first, first + 1);
        std::vector<std::uint8_t> bytes{'R','B','P','L','0','0','0','2'};
        bytes.reserve(android_vpn::protocol::MaximumPreparedPlanBytes);
        const auto appendU32 = [&bytes](const std::uint32_t value) {
            for (unsigned shift = 0U; shift < 32U; shift += 8U)
                bytes.push_back(static_cast<std::uint8_t>(value >> shift));
        };
        appendU32(static_cast<std::uint32_t>(candidates.size()));
        appendU32(0U);
        const auto append = [&bytes, &appendU32](const failover::Candidate& value,
                           MobileStageProfileActivationResult& prepared) {
            const auto digest = profile::sha256(value.id);
            const auto entryDigest = profile::sha256(value.entryCode);
            constexpr std::size_t MetadataBytes = 64U + 4U + MobileRouteTokenBytes;
            if (!digest || !entryDigest || value.entryCode.empty() || !prepared.activated() || prepared.handoff->size() <
                    MobileProtocolValidityHandoffHeaderSize ||
                prepared.handoff->size() > android_vpn::protocol::MaximumPreparedPlanBytes - MetadataBytes ||
                bytes.size() > android_vpn::protocol::MaximumPreparedPlanBytes -
                    MetadataBytes - prepared.handoff->size()) return false;
            constexpr std::string_view ValidityMagic{"RBPH0002"};
            if (!std::ranges::equal(ValidityMagic, prepared.handoff->bytes().first(8U))) return false;
            bytes.insert(bytes.end(), digest->begin(), digest->end());
            bytes.insert(bytes.end(), entryDigest->begin(), entryDigest->end());
            appendU32(static_cast<std::uint32_t>(prepared.handoff->size()));
            bytes.insert(bytes.end(), prepared.routeToken.bytes().begin(), prepared.routeToken.bytes().end());
            bytes.insert(bytes.end(), prepared.handoff->bytes().begin(), prepared.handoff->bytes().end());
            return true;
        };
        bool valid = append(candidates.front(), activated);
        std::uint32_t keptCount = valid ? 1U : 0U;
        // Leave time for one bounded Android DNS lookup and Binder submission
        // before any 30-second prepared-network token can expire.
        const auto backupDeadline = primaryPreparationStarted + std::chrono::seconds(20);
        for (std::size_t index = 1U; valid && index < candidates.size() && monotonicNow_() < backupDeadline; ++index) {
            const auto end = candidates.begin() + static_cast<std::ptrdiff_t>(index);
            if (std::ranges::find(candidates.begin(), end, candidates[index].id,
                    &failover::Candidate::id) != end) { valid = false; break; }
            auto backup = activationClient_->activateStagedProfile(selectionFor(candidates[index]), *endpointPreparer_);
            if (!backup.activated()) {
                if (backup.error == MobileStageProfileActivationError::EndpointPreparationUnavailable) {
                    trace(172U, "service_backup_dropped", "mobile_activation_endpoint_preparation_unavailable",
                        lastSnapshot_, static_cast<unsigned>(index));
                    continue;
                }
                profile::secureWipe(bytes);
                const auto reason = std::string("mobile_activation_") +
                    std::string(mobileStageProfileActivationErrorCode(backup.error));
                trace(167U, "connect_failed", reason, lastSnapshot_, static_cast<unsigned>(backup.error));
                return failover::AgentConnectResult::failure(reason);
            }
            if (monotonicNow_() >= backupDeadline) break;
            valid = append(candidates[index], backup);
            if (valid) ++keptCount;
        }
        if (valid && monotonicNow_() >= primaryPreparationStarted + std::chrono::seconds(25)) {
            // A delayed lookup or process suspension may have aged the whole plan.
            // Reprepare only the primary so no older backup can reject submission.
            profile::secureWipe(std::span(bytes).subspan(16U));
            bytes.resize(16U);
            activated = activationClient_->activateStagedProfile(selection, *endpointPreparer_);
            if (!activated.activated()) {
                const auto reason = std::string("mobile_activation_") +
                    std::string(mobileStageProfileActivationErrorCode(activated.error));
                trace(167U, "connect_failed", reason, lastSnapshot_, static_cast<unsigned>(activated.error));
                return failover::AgentConnectResult::failure(reason);
            }
            valid = append(candidates.front(), activated);
            keptCount = 1U;
        }
        if (!valid) {
            profile::secureWipe(bytes);
            trace(167U, "connect_failed", "mobile_service_plan_invalid", lastSnapshot_);
            return failover::AgentConnectResult::failure("mobile_service_plan_invalid");
        }
        for (unsigned index = 0U; index < 4U; ++index)
            bytes[8U + index] = static_cast<std::uint8_t>(keptCount >> (index * 8U));
        trace(170U, "service_plan_ready", "none", lastSnapshot_, keptCount);
        lastSnapshot_ = platform_->startPreparedPlanOwned(profile::SecretBytes(std::move(bytes)));
    } else {
        lastSnapshot_ = platform_->startPreparedOwned(
            std::move(*activated.handoff), std::move(activated.routeToken));
    }
    if (!acceptedStartState(lastSnapshot_.state) ||
        lastSnapshot_.error != MobileVpnPlatformError::None) {
        if (lastSnapshot_.error == MobileVpnPlatformError::ProfileValidityRejected) {
            static_cast<void>(activationClient_->invalidateStagedProfile(
                selection, LocalAgentSessionError::ClockUntrusted));
        }
        const auto reason = platformErrorCode(lastSnapshot_);
        trace(167U, "connect_failed", reason, lastSnapshot_);
        return failover::AgentConnectResult::failure(reason);
    }
    activeSelection_ = selection;
    if (lastSnapshot_.ownedSession && matchesProfile(*lastSnapshot_.ownedSession))
        ownedSession_ = lastSnapshot_.ownedSession;
    acceptedGeneration_ = lastSnapshot_.generation;
    activeReported_ = false;
    trace(164U, "start_accepted", "none", lastSnapshot_);
    return failover::AgentConnectResult::success();
}

bool MobileVpnAgent::serviceUserStopped() const noexcept
{
    return lastSnapshot_.userStopEpoch != 0U &&
        (!ownedSession_ || lastSnapshot_.userStopEpoch == ownedSession_->epoch);
}

void MobileVpnAgent::clearServiceUserStop()
{
    if (serviceUserStopped()) platform_->clearUserStop(lastSnapshot_.userStopEpoch);
}

bool MobileVpnAgent::adoptServiceOwnedCleanup(const bool retainPrimary, const bool protectedState)
{
    if (retainPrimary || protectedState || !serviceUserStopped()) return false;
    pendingConsentCandidate_.reset();
    activeSelection_.reset();
    ownedSession_.reset();
    acceptedGeneration_ = 0U;
    activeReported_ = false;
    startDeadline_.reset();
    return true;
}

void MobileVpnAgent::disconnect()
{
    lastSnapshot_ = platform_->snapshot();
    if (ownedSession_) {
        const auto expectedEpoch = ownedSession_->epoch;
        for (unsigned attempt = 0U; attempt < 3U; ++attempt) {
            if (lastSnapshot_.ownedSession && matchesProfile(*lastSnapshot_.ownedSession) &&
                lastSnapshot_.ownedSession->epoch == expectedEpoch)
                ownedSession_ = lastSnapshot_.ownedSession;
            lastSnapshot_ = platform_->stopOwned(*ownedSession_);
            if (lastSnapshot_.state != MobileVpnPlatformState::Active &&
                lastSnapshot_.state != MobileVpnPlatformState::Starting &&
                lastSnapshot_.state != MobileVpnPlatformState::Stopping) break;
            lastSnapshot_ = platform_->snapshot();
            if (!lastSnapshot_.ownedSession || !matchesProfile(*lastSnapshot_.ownedSession) ||
                lastSnapshot_.ownedSession->epoch != expectedEpoch) break;
        }
        const bool successorObserved = lastSnapshot_.ownedSession &&
            (!matchesProfile(*lastSnapshot_.ownedSession) || lastSnapshot_.ownedSession->epoch != expectedEpoch);
        if (!successorObserved && (acceptedStartState(lastSnapshot_.state) ||
            lastSnapshot_.state == MobileVpnPlatformState::Stopping ||
            lastSnapshot_.state == MobileVpnPlatformState::Unavailable)) {
            // Keep the receipt and descriptor so another explicit Stop can
            // retry; never present a still-owned running TUN as released.
            trace(171U, "service_stop_unconfirmed", "mobile_platform_failure", lastSnapshot_);
            return;
        }
    } else if (activeSelection_.has_value() || pendingConsentCandidate_ ||
        lastSnapshot_.state == MobileVpnPlatformState::ConsentPending ||
        lastSnapshot_.state == MobileVpnPlatformState::Starting ||
        lastSnapshot_.state == MobileVpnPlatformState::Active ||
        lastSnapshot_.state == MobileVpnPlatformState::Stopping) {
        // A UI without an exact service receipt cannot stop a successor VPN.
        if (!platform_->supportsServiceFailover() || pendingConsentCandidate_ ||
            lastSnapshot_.state == MobileVpnPlatformState::ConsentPending)
            lastSnapshot_ = platform_->stop();
    }
    if (pendingConsentCandidate_) {
        trace(168U, "connect_cancelled", "mobile_connect_cancelled", lastSnapshot_);
    }
    pendingConsentCandidate_.reset();
    activeSelection_.reset();
    ownedSession_.reset();
    acceptedGeneration_ = 0U;
    activeReported_ = false;
    startDeadline_.reset();
}

failover::HealthSnapshot MobileVpnAgent::health()
{
    lastSnapshot_ = platform_->snapshot();
    if (serviceUserStopped()) return awaitingPlatform();
    if (pendingConsentCandidate_) {
        if (lastSnapshot_.state == MobileVpnPlatformState::ConsentPending) {
            return awaitingPlatform();
        }
        auto candidate = std::move(*pendingConsentCandidate_);
        pendingConsentCandidate_.reset();
        if (lastSnapshot_.state == MobileVpnPlatformState::Ready &&
            lastSnapshot_.error == MobileVpnPlatformError::None) {
            trace(166U, "consent_resume", "none", lastSnapshot_);
            const auto resumed = startCandidate(candidate);
            if (!resumed.connected) {
                auto failed = failover::HealthSnapshot::hardFailureSample();
                failed.errorCode = resumed.errorCode;
                return failed;
            }
        } else {
            const auto reason = lastSnapshot_.state == MobileVpnPlatformState::Revoked
                ? "mobile_consent_revoked" : platformErrorCode(lastSnapshot_);
            trace(167U, "connect_failed", reason, lastSnapshot_);
            // Clear the terminal prompt marker so the next explicit user
            // request can ask again. This attempt never reopens a dialog.
            static_cast<void>(platform_->stop());
            auto failed = failover::HealthSnapshot::hardFailureSample();
            failed.errorCode = reason;
            return failed;
        }
    }
    // Native validity refusal may already have retired the plan, making the
    // owned envelope unavailable. Preserve its fixed reason before identity
    // reconciliation so renewal invalidates the rejected staged binding.
    if (lastSnapshot_.error == MobileVpnPlatformError::ProfileValidityRejected) {
        if (activeSelection_) static_cast<void>(activationClient_->invalidateStagedProfile(
            *activeSelection_, LocalAgentSessionError::ClockUntrusted));
        auto failed = failover::HealthSnapshot::hardFailureSample();
        failed.errorCode = "mobile_profile_validity_rejected";
        return failed;
    }
    if (ownedSession_ && lastSnapshot_.ownedSession &&
        matchesProfile(*lastSnapshot_.ownedSession) &&
        lastSnapshot_.ownedSession->epoch == ownedSession_->epoch) {
        ownedSession_ = lastSnapshot_.ownedSession;
    }
    if (ownedSession_ && (!lastSnapshot_.ownedSession ||
        !matchesProfile(*lastSnapshot_.ownedSession) ||
        lastSnapshot_.ownedSession->epoch != ownedSession_->epoch)) {
        // A Binder reconnect supplies no evidence about the held native
        // tunnel. Preserve the independent owner's recovery until an exact
        // authenticated snapshot is observed again.
        if (lastSnapshot_.state == MobileVpnPlatformState::Unavailable)
            return awaitingPlatform();
        auto failure = failover::HealthSnapshot::hardFailureSample();
        failure.errorCode = "mobile_service_session_changed";
        return failure;
    }
    if (!activeSelection_.has_value() ||
        lastSnapshot_.generation < acceptedGeneration_ ||
        lastSnapshot_.error != MobileVpnPlatformError::None ||
        terminalFailureState(lastSnapshot_.state)) {
        auto failed = failover::HealthSnapshot::hardFailureSample();
        if (lastSnapshot_.error != MobileVpnPlatformError::None ||
            terminalFailureState(lastSnapshot_.state)) {
            failed.errorCode = lastSnapshot_.state == MobileVpnPlatformState::Revoked
                ? "mobile_consent_revoked" : platformErrorCode(lastSnapshot_);
        } else if (activeSelection_ && lastSnapshot_.generation < acceptedGeneration_) {
            failed.errorCode = "mobile_platform_generation_stale";
        }
        if (activeSelection_ && !failed.errorCode.empty() &&
            failed.errorCode != lastHealthFailure_) {
            trace(167U, "connect_failed", failed.errorCode, lastSnapshot_);
            lastHealthFailure_ = failed.errorCode;
        }
        return failed;
    }
    if (lastSnapshot_.state == MobileVpnPlatformState::Starting) {
        // The service owns every bounded native startup and backup attempt.
        // Activity polling must not create a competing recovery loop.
        if (ownedSession_) return awaitingPlatform();
        if (startDeadline_ && monotonicNow_() < *startDeadline_) {
            return awaitingPlatform();
        }
        auto failed = failover::HealthSnapshot::hardFailureSample();
        failed.errorCode = "mobile_connect_deadline_exceeded";
        if (lastHealthFailure_ != failed.errorCode) {
            trace(167U, "connect_failed", failed.errorCode, lastSnapshot_);
            lastHealthFailure_ = failed.errorCode;
        }
        return failed;
    }
    if (lastSnapshot_.state != MobileVpnPlatformState::Active ||
        !lastSnapshot_.trafficContained || !lastSnapshot_.engineRunning) {
        auto failed = failover::HealthSnapshot::hardFailureSample();
        failed.errorCode = "mobile_platform_inconsistent";
        if (lastHealthFailure_ != failed.errorCode) {
            trace(167U, "connect_failed", failed.errorCode, lastSnapshot_);
            lastHealthFailure_ = failed.errorCode;
        }
        return failed;
    }
    if (!activeReported_) {
        trace(169U, "platform_active", "none", lastSnapshot_);
        activeReported_ = true;
    }
    startDeadline_.reset();

    // Active is a strict platform contract, not a request acknowledgement:
    // Android publishes it only after VpnService owns the full-route TUN and
    // the selected native engine passes its activation gate (WG/AWG peer
    // handshake, OpenVPN connected; sing-box runtime startup). Apple publishes
    // it after startTunnel. The Android owner optionally carries actual native
    // peer counters; neither platform snapshot proves DNS/HTTPS exit probes.
    auto result = failover::HealthSnapshot{
        .engineHealthy = true,
        .nativeAuthenticated = true,
        .rxObserved = true,
        .dnsHealthy = false,
        .egressProbeHealthy = false,
        .peerStatisticsAvailable = false,
    };
    if (ownedSession_ && ownedSession_->statisticsAvailable) {
        result.rxBytes = ownedSession_->rxBytes;
        result.txBytes = ownedSession_->txBytes;
        result.peerStatisticsAvailable = true;
        result.counterIdentity.provenance = ownedSession_->counterProvenance == 1U
            ? traffic::TrafficCounterProvenance::WireGuardPeer
            : traffic::TrafficCounterProvenance::AmneziaWireGuardPeer;
        for (std::size_t index = 0U; index < 8U; ++index)
            result.counterIdentity.epoch[index] = static_cast<std::uint8_t>(ownedSession_->epoch >> (index * 8U));
    }
    return result;
}

bool MobileVpnAgent::matchesProfile(const MobileVpnOwnedSession& session) const
{
    if (session.epoch == 0U) return false;
    if (ownedSession_ && session.manifestVersion < ownedSession_->manifestVersion) return false;
    // A private service receipt can advance the lease of an already-owned
    // native session. It cannot admit a replacement session or a rollback.
    const bool continuing = ownedSession_ && session.epoch == ownedSession_->epoch &&
        session.profileBinding == ownedSession_->profileBinding &&
        session.manifestVersion >= ownedSession_->manifestVersion;
    // The service can keep a tunnel of an earlier version of this same profile
    // when a renewal cannot replace it in place. An app process that starts
    // later still owns that tunnel; a newer version is never taken on trust.
    if (!continuing && session.manifestVersion > profile_.manifestVersion) return false;
    const auto digest = profile::sha256("Devour.MobileProfileLease.v1:" + profile_.profileId + ":" + profile_.deviceId);
    if (!digest) return false;
    constexpr std::string_view Hex{"0123456789abcdef"};
    std::string expected;
    expected.reserve(64U);
    for (const auto byte : *digest) { expected.push_back(Hex[byte >> 4U]); expected.push_back(Hex[byte & 15U]); }
    return session.profileBinding == expected;
}

void MobileVpnAgent::reconcileStagedProfile()
{
    // Service observations preserve ownership only. New activation selections
    // still come from the authenticated, rollback-checked ciphertext stage.
    auto staged = activationClient_->recoverStagedProfile();
    if (staged.recovered() && staged.request->profileId == profile_.profileId &&
        staged.request->deviceId == profile_.deviceId &&
        staged.request->manifestVersion > profile_.manifestVersion) {
        profile_.manifestVersion = staged.request->manifestVersion;
    }
}

std::optional<failover::Candidate> MobileVpnAgent::serviceOwnedCandidate(
    const std::vector<failover::Candidate>& signedCandidates)
{
    lastSnapshot_ = platform_->snapshot();
    if (lastSnapshot_.ownedSession &&
        lastSnapshot_.ownedSession->manifestVersion > profile_.manifestVersion)
        reconcileStagedProfile();
    if (!lastSnapshot_.ownedSession || !matchesProfile(*lastSnapshot_.ownedSession) ||
        (lastSnapshot_.state != MobileVpnPlatformState::Starting &&
            lastSnapshot_.state != MobileVpnPlatformState::Active)) return std::nullopt;
    if (ownedSession_ && ownedSession_->epoch != lastSnapshot_.ownedSession->epoch)
        return std::nullopt;
    const auto candidate = std::ranges::find_if(signedCandidates, [this](const auto& value) {
        const auto digest = profile::sha256(value.id);
        return digest && *digest == lastSnapshot_.ownedSession->candidateDigest;
    });
    if (candidate == signedCandidates.end()) return std::nullopt;
    const bool changed = !activeSelection_ || activeSelection_->candidateId != candidate->id ||
        acceptedGeneration_ != lastSnapshot_.generation;
    activeSelection_ = selectionFor(*candidate);
    ownedSession_ = lastSnapshot_.ownedSession;
    // A refusal of the older lease must not invalidate the newer staged one.
    if (ownedSession_->manifestVersion < profile_.manifestVersion)
        activeSelection_->manifestVersion = ownedSession_->manifestVersion;
    acceptedGeneration_ = lastSnapshot_.generation;
    protectionRequested_ = true;
    pendingConsentCandidate_.reset();
    startDeadline_.reset();
    if (changed) trace(173U, "service_reattached", "none", lastSnapshot_);
    return *candidate;
}

void MobileVpnAgent::setServiceFailoverCandidates(std::vector<failover::Candidate> candidates, bool)
{
    serviceCandidates_ = std::move(candidates);
}

MobileVpnStandbyObservation MobileVpnAgent::serviceStandby(
    const std::vector<failover::Candidate>& signedCandidates) const
{
    // Read only an owner observation already authenticated by regular health
    // polling/adoption. A UI property getter never starts another transport.
    if (!ownedSession_ || !lastSnapshot_.ownedSession ||
        (lastSnapshot_.state != MobileVpnPlatformState::Active &&
            lastSnapshot_.state != MobileVpnPlatformState::Starting) ||
        lastSnapshot_.error != MobileVpnPlatformError::None ||
        !lastSnapshot_.trafficContained ||
        !matchesProfile(*lastSnapshot_.ownedSession) ||
        lastSnapshot_.ownedSession->epoch != ownedSession_->epoch) return {};
    const auto& owner = *lastSnapshot_.ownedSession;
    MobileVpnStandbyObservation observation{.reason = owner.standbyReason};
    if (owner.standbyState == 0U) return observation;
    if (owner.standbyState > 2U || (owner.standbyState == 2U &&
        (!owner.standbyHandshakeReady || !owner.standbyEgressVerified ||
         !lastSnapshot_.engineRunning || lastSnapshot_.state != MobileVpnPlatformState::Active))) return {};
    const auto findDigest = [&signedCandidates](const auto& expected) {
        return std::ranges::find_if(signedCandidates, [&expected](const auto& value) {
            const auto digest = profile::sha256(value.id);
            return digest && *digest == expected;
        });
    };
    const auto active = findDigest(owner.candidateDigest);
    const auto reserve = findDigest(owner.standbyCandidateDigest);
    const auto warmProtocol = [](const auto& candidate) {
        const auto* descriptor = findProtocolDescriptor(candidate.protocol);
        return descriptor && (descriptor->engine == ProtocolEngineKind::WireGuard ||
            descriptor->engine == ProtocolEngineKind::AmneziaWireGuard);
    };
    if (active == signedCandidates.end() || reserve == signedCandidates.end() ||
        active->id == reserve->id || active->entryCode.empty() || reserve->entryCode.empty() ||
        active->entryCode == reserve->entryCode || !warmProtocol(*active) || !warmProtocol(*reserve))
        return {};
    observation.state = owner.standbyState;
    observation.candidate = *reserve;
    return observation;
}

bool MobileVpnAgent::serviceSessionStarting() const noexcept
{
    return ownedSession_ && lastSnapshot_.ownedSession &&
        lastSnapshot_.state == MobileVpnPlatformState::Starting &&
        lastSnapshot_.error == MobileVpnPlatformError::None &&
        ownedSession_->epoch == lastSnapshot_.ownedSession->epoch &&
        ownedSession_->manifestVersion == lastSnapshot_.ownedSession->manifestVersion &&
        ownedSession_->profileBinding == lastSnapshot_.ownedSession->profileBinding;
}

MobileVpnPlatformSnapshot
MobileVpnAgent::platformSnapshotForTesting() const noexcept
{
    return lastSnapshot_;
}

LocalAgentSessionSelection MobileVpnAgent::selectionFor(
    const failover::Candidate& candidate) const
{
    return {
        .profileId = profile_.profileId,
        .deviceId = profile_.deviceId,
        .manifestVersion = profile_.manifestVersion,
        .candidateId = candidate.id,
    };
}

std::string MobileVpnAgent::platformErrorCode(
    const MobileVpnPlatformSnapshot& snapshot)
{
    switch (snapshot.error) {
    case MobileVpnPlatformError::None:
        break;
    case MobileVpnPlatformError::ConsentRequired:
        return "mobile_consent_required";
    case MobileVpnPlatformError::ConsentPending:
        return "mobile_consent_pending";
    case MobileVpnPlatformError::ConsentDenied:
        return "mobile_consent_denied";
    case MobileVpnPlatformError::InvalidRequest:
        return "mobile_platform_invalid_request";
    case MobileVpnPlatformError::EngineUnavailable:
        return "mobile_engine_unavailable";
    case MobileVpnPlatformError::PlatformUnavailable:
        return "mobile_platform_unavailable";
    case MobileVpnPlatformError::SystemFailure:
        return "mobile_platform_failure";
    case MobileVpnPlatformError::DeadlineEnforcementUnavailable:
        return "mobile_deadline_enforcement_unavailable";
    case MobileVpnPlatformError::ProfileValidityRejected:
        return "mobile_profile_validity_rejected";
    }
    switch (snapshot.state) {
    case MobileVpnPlatformState::ConsentRequired:
        return "mobile_consent_required";
    case MobileVpnPlatformState::ConsentPending:
        return "mobile_consent_pending";
    case MobileVpnPlatformState::Revoked:
        return "mobile_consent_revoked";
    case MobileVpnPlatformState::Unavailable:
        return "mobile_platform_unavailable";
    case MobileVpnPlatformState::Failed:
        return "mobile_platform_failure";
    case MobileVpnPlatformState::Ready:
    case MobileVpnPlatformState::Starting:
    case MobileVpnPlatformState::Active:
    case MobileVpnPlatformState::Stopping:
        return "mobile_connect_rejected";
    }
    return "mobile_connect_rejected";
}

} // namespace devour::agent::mobile
