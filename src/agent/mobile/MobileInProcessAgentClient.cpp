#include "agent/mobile/MobileInProcessAgentClient.h"

#include "agent/AgentEncryptionIdentity.h"
#include "agent/CredentialEnvelope.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/ProtocolDescriptor.h"
#include "agent/ProfileValidityProof.h"
#include "client/DeviceIdentity.h"
#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <cstdint>
#include <ranges>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>
#if defined(__ANDROID__)
#include <android/log.h>
#endif

namespace devour::agent::mobile {
namespace {

[[nodiscard]] IMobileStageProfileRecordBackend& requireStageBackend(
    const std::unique_ptr<IMobileStageProfileRecordBackend>& backend)
{
    if (!backend) {
        throw std::invalid_argument(
            "mobile agent requires a stage store");
    }
    return *backend;
}

[[nodiscard]] LocalAgentError mapStoreError(
    const MobileStageProfileStoreError error) noexcept
{
    switch (error) {
    case MobileStageProfileStoreError::None:
        return LocalAgentError::None;
    case MobileStageProfileStoreError::InvalidRequest:
        return LocalAgentError::InvalidRequest;
    case MobileStageProfileStoreError::Conflict:
    case MobileStageProfileStoreError::Rollback:
    case MobileStageProfileStoreError::InvalidRecord:
        return LocalAgentError::Rejected;
    case MobileStageProfileStoreError::ProfileExpired:
        return LocalAgentError::ProfileExpired;
    case MobileStageProfileStoreError::ClockUntrusted:
        return LocalAgentError::ClockUntrusted;
    case MobileStageProfileStoreError::NotFound:
    case MobileStageProfileStoreError::ProtectFailure:
    case MobileStageProfileStoreError::UnprotectFailure:
    case MobileStageProfileStoreError::StorageFailure:
        return LocalAgentError::Unavailable;
    }
    return LocalAgentError::Unavailable;
}

} // namespace

MobileInProcessAgentClient::MobileInProcessAgentClient(
    std::unique_ptr<client::IDeviceCredentialStore> credentialStore,
    std::unique_ptr<IMobileStageProfileRecordBackend> stageBackend)
    : MobileInProcessAgentClient(
          std::move(credentialStore), std::move(stageBackend),
          {"wg_adaptive"})
{
}

MobileInProcessAgentClient::MobileInProcessAgentClient(
    std::unique_ptr<client::IDeviceCredentialStore> credentialStore,
    std::unique_ptr<IMobileStageProfileRecordBackend> stageBackend,
    std::vector<std::string> supportedProtocols,
    const bool sessionRuntimeAvailable,
    std::shared_ptr<IProfileValidityClock> validityClock,
    std::unique_ptr<IMobileStageProfileRecordBackend> identityBackend)
    : credentialStore_(std::move(credentialStore)),
      stageBackend_(std::move(stageBackend)),
      stageStore_(requireStageBackend(stageBackend_)),
      supportedProtocols_(std::move(supportedProtocols)),
      sessionRuntimeAvailable_(sessionRuntimeAvailable),
      validityClock_(validityClock ? std::move(validityClock) : std::make_shared<SystemProfileValidityClock>()),
      identityBackend_(std::move(identityBackend))
{
    const bool canonicalProtocols = !supportedProtocols_.empty() &&
        supportedProtocols_.size() <= protocolDescriptors().size() &&
        std::ranges::all_of(
            supportedProtocols_, [](const std::string& protocol) {
                return findProtocolDescriptor(protocol) != nullptr;
            });
    auto sortedProtocols = supportedProtocols_;
    std::ranges::sort(sortedProtocols);
    if (!credentialStore_ || !canonicalProtocols ||
        std::ranges::adjacent_find(sortedProtocols) !=
            sortedProtocols.end()) {
        throw std::invalid_argument(
            "mobile agent requires stores and exact protocol capabilities");
    }
}

AgentEncryptionIdentityLoad MobileInProcessAgentClient::loadAgentIdentity()
{
    try {
        // This record lives in a distinct protected service from ciphertext
        // stages. It exists before enrollment and is never replaced on retry.
        constexpr std::string_view magic = "RBIK0001";
        constexpr std::size_t keyIdSize = 63U;
        constexpr std::size_t recordSize = 8U + 32U + 32U + keyIdSize;
        for (unsigned attempt = 0U; attempt < 8U; ++attempt) {
            auto credentials = credentialStore_->load();
            if (!credentials.loaded() && credentials.error != client::DeviceCredentialStoreError::NotFound) {
                return {.error = AgentEncryptionIdentityError::StorageFailure};
            }
            AgentEncryptionIdentityLoad identity{.error = AgentEncryptionIdentityError::NotFound};
            if (identityBackend_) {
                auto stored = identityBackend_->load();
                if (stored.loaded()) {
                    const auto bytes = stored.record.bytes();
                    if (bytes.size() != recordSize || !std::ranges::equal(bytes.first(8U), magic)) {
                        return {.error = AgentEncryptionIdentityError::InvalidRecord};
                    }
                    AgentEncryptionIdentityMaterial parsed;
                    std::ranges::copy(bytes.subspan(8U, 32U), parsed.identity.publicKey.begin());
                    parsed.privateKey = profile::SecretBytes(std::vector<std::uint8_t>(
                        bytes.begin() + 40, bytes.begin() + 72));
                    parsed.identity.keyId.assign(reinterpret_cast<const char*>(bytes.data() + 72U), keyIdSize);
                    if (!isValidAgentEncryptionIdentityMaterial(parsed)) {
                        return {.error = AgentEncryptionIdentityError::InvalidRecord};
                    }
                    identity = {.material = std::move(parsed), .error = AgentEncryptionIdentityError::None};
                } else if (stored.error != MobileStageProfileBackendError::NotFound) {
                    return {.error = AgentEncryptionIdentityError::UnprotectFailure};
                }
            }
            if (!identity.loaded()) {
                if (credentials.loaded()) {
                    const auto& previous = credentials.credentials->identity;
                    // Import an existing client-owned key once. A missing
                    // already agent-owned key is loss of trust, not rotation.
                    if (!client::isValidDeviceIdentityMaterial(previous) ||
                        previous.encryptionKeyOwner != client::DeviceEncryptionKeyOwner::Client ||
                        previous.encryptionPrivateKey.size() != AgentEncryptionKeyBytes) {
                        return {.error = AgentEncryptionIdentityError::InvalidRecord};
                    }
                    identity = {.material = AgentEncryptionIdentityMaterial{
                        .identity = {.publicKey = previous.encryptionPublicKey, .keyId = previous.encryptionKeyId},
                        .privateKey = profile::SecretBytes(std::vector<std::uint8_t>(
                            previous.encryptionPrivateKey.bytes().begin(), previous.encryptionPrivateKey.bytes().end()))},
                        .error = AgentEncryptionIdentityError::None};
                } else if (identityBackend_) {
                    identity = generateAgentEncryptionIdentity();
                } else {
                    return {.error = AgentEncryptionIdentityError::NotFound};
                }
                if (!identity.loaded() || !isValidAgentEncryptionIdentityMaterial(*identity.material)) return identity;
                if (identityBackend_) {
                    std::vector<std::uint8_t> bytes(magic.begin(), magic.end());
                    const auto& material = *identity.material;
                    bytes.insert(bytes.end(), material.identity.publicKey.begin(), material.identity.publicKey.end());
                    bytes.insert(bytes.end(), material.privateKey.bytes().begin(), material.privateKey.bytes().end());
                    bytes.insert(bytes.end(), material.identity.keyId.begin(), material.identity.keyId.end());
                    profile::SecretBytes record(std::move(bytes));
                    const auto digest = profile::sha256(std::string_view(
                        reinterpret_cast<const char*>(record.bytes().data()), record.size()));
                    if (!digest) return {.error = AgentEncryptionIdentityError::ProtectFailure};
                    const auto saved = identityBackend_->addIfAbsent(record.bytes(), *digest);
                    if (saved == MobileStageProfileBackendError::Conflict) continue;
                    if (saved != MobileStageProfileBackendError::None) {
                        return {.error = AgentEncryptionIdentityError::StorageFailure};
                    }
                }
            }
            if (identityBackend_ && credentials.loaded()) {
                auto& previous = credentials.credentials->identity;
                if (previous.encryptionPublicKey != identity.material->identity.publicKey ||
                    previous.encryptionKeyId != identity.material->identity.keyId) {
                    return {.error = AgentEncryptionIdentityError::InvalidRecord};
                }
                if (previous.encryptionKeyOwner == client::DeviceEncryptionKeyOwner::Client) {
                    previous.encryptionKeyOwner = client::DeviceEncryptionKeyOwner::LocalAgent;
                    previous.encryptionPrivateKey = {};
                    if (credentialStore_->save(*credentials.credentials) != client::DeviceCredentialStoreError::None) {
                        return {.error = AgentEncryptionIdentityError::StorageFailure};
                    }
                }
            }
            return identity;
        }
    } catch (...) {}
    return {.error = AgentEncryptionIdentityError::StorageFailure};
}

AgentEncryptionIdentityResult MobileInProcessAgentClient::encryptionIdentity()
{
    if (!identityBackend_) return {.error = LocalAgentError::Unavailable};
    auto loaded = loadAgentIdentity();
    return loaded.loaded()
        ? AgentEncryptionIdentityResult{.identity = loaded.material->identity, .error = LocalAgentError::None}
        : AgentEncryptionIdentityResult{.error = LocalAgentError::Unavailable};
}

std::shared_ptr<IProfileValidityClock> MobileInProcessAgentClient::authenticatedValidityClock()
{
    // A pre-authenticated injected clock is only permitted in the portable
    // legacy/test composition. Production always uses the protected key.
    if (!identityBackend_ && sampleProfileValidityCapabilities(*validityClock_)) return validityClock_;
    auto identity = loadAgentIdentity();
    if (!identity.loaded()) return std::make_shared<SystemProfileValidityClock>(); // no proof: schema2 fails closed
    return std::make_shared<AuthenticatedProfileValidityClock>(validityClock_, *identity.material);
}

LocalAgentCapabilities MobileInProcessAgentClient::capabilities()
{
    const auto clock = authenticatedValidityClock();
    const auto sample = sampleProfileValidityCapabilities(*clock);
    return {
        .available = true,
        .protocolVersion = LocalAgentProtocolVersion,
        .maximumRequestBytes =
            MobileStageProfileCapabilityRequestBytes,
        .supportedProtocols = supportedProtocols_,
        // Session calls are performed by MobileVpnAgent through the platform
        // owner rather than by this ciphertext staging object. Advertising is
        // enabled only in a composition that includes that real owner.
        .sessionCommandsAvailable = sessionRuntimeAvailable_,
        .healthCommandAvailable = sessionRuntimeAvailable_,
        .profileBootId = sample ? std::optional<std::string>(sample->profileBootId) : std::nullopt,
        .profileBootElapsedMilliseconds = sample
            ? std::optional<std::uint64_t>(sample->profileBootElapsedMilliseconds) : std::nullopt,
    };
}

LocalAgentError MobileInProcessAgentClient::validateEncryptedProfile(
    const StageProfileRequest& request, ProfileValidityLease& lease)
{
    try {
        if (!isCanonicalMobileStageProfileRequest(request)) {
            return LocalAgentError::InvalidRequest;
        }
        if (const auto error = lease.checkNewConnection(); error != LocalAgentSessionError::None) {
            return rejectValidity(request, error);
        }
        auto agentIdentity = loadAgentIdentity();
        if (!agentIdentity.loaded()) return LocalAgentError::AuthenticationRequired;
        auto loaded = credentialStore_->load();
        if (loaded.error == client::DeviceCredentialStoreError::NotFound) {
            return LocalAgentError::AuthenticationRequired;
        }
        if (!loaded.loaded()) {
            return LocalAgentError::Unavailable;
        }
        auto& credentials = *loaded.credentials;
        if (credentials.profileId != request.profileId ||
            credentials.deviceId != request.deviceId ||
            !client::isValidDeviceIdentityMaterial(credentials.identity) ||
            credentials.identity.encryptionPublicKey != agentIdentity.material->identity.publicKey ||
            credentials.identity.encryptionKeyId != agentIdentity.material->identity.keyId) {
            return LocalAgentError::AuthenticationRequired;
        }

        const auto& recipient = *agentIdentity.material;
        if (!isValidAgentEncryptionIdentityMaterial(recipient)) {
            return LocalAgentError::AuthenticationRequired;
        }

        for (const auto& candidate : request.candidates) {
            if (const auto error = lease.checkNewConnection(); error != LocalAgentSessionError::None) {
                return rejectValidity(request, error);
            }
            if (std::ranges::find(
                    supportedProtocols_, candidate.protocol) ==
                supportedProtocols_.end()) {
                return LocalAgentError::CapabilityUnavailable;
            }
            if (candidate.recipientKeyId != recipient.identity.keyId) {
                return LocalAgentError::AuthenticationRequired;
            }
            auto opened = openCredentialEnvelope(
                recipient,
                credentialEnvelopeContext(request, candidate),
                candidate.encryptedConfiguration);
            if (!opened.opened()) {
#if defined(__ANDROID__)
                __android_log_print(ANDROID_LOG_WARN, "DevourProfile",
                    "code=142 event=envelope_rejected error=%u", static_cast<unsigned>(opened.error));
#endif
                return LocalAgentError::Rejected;
            }
            auto configuration = validateProtocolConfiguration(
                candidate, *opened.plaintext);
            if (!configuration.validated()) {
#if defined(__ANDROID__)
                __android_log_print(ANDROID_LOG_WARN, "DevourProfile",
                    "code=143 event=configuration_rejected error=%u", static_cast<unsigned>(configuration.error));
#endif
                return configuration.error ==
                        ProtocolConfigurationError::UnsupportedProtocol
                    ? LocalAgentError::CapabilityUnavailable
                    : LocalAgentError::Rejected;
            }
        }
        return rejectValidity(request, lease.checkNewConnection());
    } catch (...) {
        return LocalAgentError::Unavailable;
    }
}

LocalAgentError MobileInProcessAgentClient::rejectValidity(
    const StageProfileRequest& request, LocalAgentSessionError error)
{
    if (error == LocalAgentSessionError::None) return LocalAgentError::None;
    const auto invalidated = stageStore_.invalidateValidity(request, error);
    if (invalidated != MobileStageProfileStoreError::None && invalidated != MobileStageProfileStoreError::NotFound) {
        return LocalAgentError::Unavailable;
    }
    return localAgentStageValidityError(error);
}

LocalAgentResult MobileInProcessAgentClient::stageProfile(
    StageProfileRequest request)
{
    ProfileValidityLease lease(authenticatedValidityClock());
    auto existing = stageStore_.load();
    LocalAgentSessionError timeError;
    if (existing.loaded() && existing.request->profileId == request.profileId &&
        existing.request->deviceId == request.deviceId &&
        existing.request->manifestVersion == request.manifestVersion && request.validity) {
        if (existing.validityFailure != LocalAgentSessionError::None) {
            return {.error = localAgentStageValidityError(existing.validityFailure)};
        }
        if (!existing.validityAnchor || existing.request->validity != request.validity) {
            return {.error = LocalAgentError::Rejected};
        }
        timeError = lease.restore(request.validity, *existing.validityAnchor);
    } else {
        timeError = lease.begin(request.validity);
    }
    if (timeError != LocalAgentSessionError::None) {
        return {.error = rejectValidity(request, timeError)};
    }
    const auto validation = validateEncryptedProfile(request, lease);
#if defined(__ANDROID__)
    __android_log_print(validation == LocalAgentError::None ? ANDROID_LOG_INFO : ANDROID_LOG_WARN,
        "DevourProfile", "code=140 event=stage_validate agent=%u candidates=%zu",
        static_cast<unsigned>(validation), request.candidates.size());
#endif
    if (validation != LocalAgentError::None) {
        return {.error = validation};
    }
    const auto saveError = stageStore_.save(request, lease.anchor());
    const auto stored = mapStoreError(saveError);
#if defined(__ANDROID__)
    __android_log_print(stored == LocalAgentError::None ? ANDROID_LOG_INFO : ANDROID_LOG_WARN,
        "DevourProfile", "code=141 event=stage_store agent=%u", static_cast<unsigned>(stored));
#endif
    if (saveError == MobileStageProfileStoreError::Conflict && existing.loaded() &&
        existing.request->profileId == request.profileId &&
        existing.request->deviceId == request.deviceId &&
        existing.request->manifestVersion == request.manifestVersion &&
        std::ranges::any_of(request.candidates, [](const auto& candidate) {
            return candidate.protocol == "hy2_client";
        })) {
        // A1 did not advertise hy2_client. The original signed-document digest
        // is not part of RBMS0002, so this upgrade cannot safely replace its
        // same-version stage with an expanded set. Replay only the exact old
        // bytes; AtomicStore's unchanged conflict/rollback/anchor checks prove
        // it is that already staged subset. A new signed version admits HY2.
        [[maybe_unused]] const auto fullCandidateCount = request.candidates.size();
#if defined(__ANDROID__)
        std::vector<std::pair<std::size_t, std::string>> deferredCandidates;
        for (std::size_t index = 0U; index < request.candidates.size(); ++index) {
            if (request.candidates[index].protocol == "hy2_client") {
                deferredCandidates.emplace_back(index, request.candidates[index].entryCode);
            }
        }
#endif
        std::erase_if(request.candidates, [](const auto& candidate) {
            return candidate.protocol == "hy2_client";
        });
        if (request.candidates.size() >= 2U &&
            stageStore_.save(request, lease.anchor()) == MobileStageProfileStoreError::None) {
            const auto finalValidity = rejectValidity(request, lease.checkNewConnection());
            if (finalValidity != LocalAgentError::None) return {.error = finalValidity};
            LocalAgentResult replayed;
            for (const auto& candidate : request.candidates) {
                replayed.effectiveStagedCandidateIds.push_back(candidate.id);
            }
#if defined(__ANDROID__)
            for (const auto& [index, entry] : deferredCandidates) {
                __android_log_print(ANDROID_LOG_WARN, "DevourProfile",
                    "code=131 event=candidate_drop candidate=%zu entry=%s protocol=hy2_client reason_code=2 reason=awaiting_higher_signed_version",
                    index, entry.c_str());
            }
            __android_log_print(ANDROID_LOG_WARN, "DevourProfile",
                "code=144 event=stage_a1_subset_replay full_candidates=%zu staged_candidates=%zu reason_code=2 reason=awaiting_higher_signed_version requires_new_manifest=1",
                fullCandidateCount, request.candidates.size());
#endif
            return replayed;
        }
    }
    if (stored != LocalAgentError::None) return {.error = stored};
    return {.error = rejectValidity(request, lease.checkNewConnection())};
}

MobileStageProfileRecovery
MobileInProcessAgentClient::recoverStagedProfile()
{
    auto loaded = stageStore_.load();
    if (!loaded.loaded()) {
        return {.error = mapStoreError(loaded.error)};
    }
    if (loaded.validityFailure != LocalAgentSessionError::None) {
        return {.error = localAgentStageValidityError(loaded.validityFailure)};
    }
    ProfileValidityLease lease(authenticatedValidityClock());
    const auto timeError = loaded.request->validity && loaded.validityAnchor
        ? lease.restore(loaded.request->validity, *loaded.validityAnchor)
        : lease.begin(loaded.request->validity);
    if (timeError != LocalAgentSessionError::None) {
        return {.error = rejectValidity(*loaded.request, timeError)};
    }
    const auto validation = validateEncryptedProfile(*loaded.request, lease);
    if (validation != LocalAgentError::None) {
        return {.error = validation};
    }
    return {
        .request = std::move(loaded.request),
        .error = LocalAgentError::None,
    };
}

MobileStageProfileActivationResult
MobileInProcessAgentClient::activateStagedProfile(
    const LocalAgentSessionSelection& selection,
    IMobileWireGuardEndpointPreparer& endpointPreparer)
{
    auto loaded = stageStore_.load();
    if (!loaded.loaded()) {
        return {
            .error = loaded.error == MobileStageProfileStoreError::NotFound
                ? MobileStageProfileActivationError::ProfileUnavailable
                : MobileStageProfileActivationError::RecoveryRejected,
        };
    }
    ProfileValidityLease lease(authenticatedValidityClock());
    const auto timeError = loaded.validityFailure != LocalAgentSessionError::None
        ? loaded.validityFailure : loaded.request->validity && loaded.validityAnchor
        ? lease.restore(loaded.request->validity, *loaded.validityAnchor)
        : lease.begin(loaded.request->validity);
    if (timeError != LocalAgentSessionError::None) {
        static_cast<void>(rejectValidity(*loaded.request, timeError));
        return {.error = timeError == LocalAgentSessionError::ProfileExpired
            ? MobileStageProfileActivationError::ProfileExpired
            : timeError == LocalAgentSessionError::ProfileNotYetValid
                ? MobileStageProfileActivationError::ProfileNotYetValid
                : MobileStageProfileActivationError::ClockUntrusted};
    }
    if (validateEncryptedProfile(*loaded.request, lease) != LocalAgentError::None) {
        return {
            .error =
                MobileStageProfileActivationError::RecoveryRejected,
        };
    }
    const auto selected = std::ranges::find(
        loaded.request->candidates, selection.candidateId,
        &AgentProfileCandidate::id);
    if (selected == loaded.request->candidates.end() ||
        std::ranges::find(
            supportedProtocols_, selected->protocol) ==
            supportedProtocols_.end()) {
        return {
            .error = MobileStageProfileActivationError::UnsupportedProtocol,
        };
    }
    auto identity = loadAgentIdentity();
    if (!identity.loaded()) return {.error = MobileStageProfileActivationError::CredentialUnavailable};
    auto activated = activateMobileStageProfile(
        *loaded.request,
        selection,
        *credentialStore_,
        endpointPreparer, &lease, &*identity.material);
    if (!activated.activated()) {
        static_cast<void>(rejectValidity(*loaded.request, lease.checkNewConnection()));
    }
    return activated;
}

LocalAgentError MobileInProcessAgentClient::invalidateStagedProfile(
    const LocalAgentSessionSelection& selection,
    LocalAgentSessionError failure)
{
    auto loaded = stageStore_.load();
    if (!loaded.loaded()) return mapStoreError(loaded.error);
    if (loaded.request->profileId != selection.profileId ||
        loaded.request->deviceId != selection.deviceId ||
        loaded.request->manifestVersion != selection.manifestVersion) {
        return LocalAgentError::None;
    }
    return mapStoreError(stageStore_.invalidateValidity(*loaded.request, failure));
}

} // namespace devour::agent::mobile
