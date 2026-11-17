#pragma once

#include "agent/AgentEncryptionIdentity.h"
#include "agent/LocalAgentContract.h"
#include "profile/SecretBytes.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t CredentialEnvelopeEncapsulationBytes = 32U;
inline constexpr std::size_t CredentialEnvelopeAuthenticationTagBytes = 16U;
inline constexpr std::size_t CredentialEnvelopeMinimumCiphertextBytes =
    CredentialEnvelopeEncapsulationBytes +
    CredentialEnvelopeAuthenticationTagBytes + 1U;

struct CredentialEnvelopeContext {
    std::uint32_t protocolVersion{LocalAgentProtocolVersion};
    std::uint32_t envelopeVersion{1U};
    std::string_view profileId;
    std::string_view deviceId;
    std::uint64_t manifestVersion{0U};
    std::uint32_t connectGraceSeconds{
        DefaultConnectGraceSeconds};
    std::optional<AgentProfileValidity> validity;
    std::string_view candidateId;
    std::string_view entryCode;
    std::string_view faultDomain;
    std::string_view protocol;
    std::uint32_t priority{0U};
    profile::CandidateTransport transport{
        profile::CandidateTransport::Udp};
    AgentHealthProbePolicy probePolicy{
        AgentHealthProbePolicy::TunnelNativeHttps204};
    std::string_view expectedExitRegion;
    std::string_view recipientKeyId;
    std::string_view localSourceServerId;
};

enum class CredentialEnvelopeError {
    None,
    InvalidContext,
    RecipientMismatch,
    MalformedCiphertext,
    KeyAgreementFailure,
    AuthenticationFailure,
    CryptoFailure,
};

struct CredentialEnvelopeOpenResult {
    std::optional<profile::SecretBytes> plaintext;
    CredentialEnvelopeError error{CredentialEnvelopeError::None};

    [[nodiscard]] bool opened() const noexcept
    {
        return plaintext.has_value() &&
            error == CredentialEnvelopeError::None;
    }
};

struct CredentialEnvelopeSealResult {
    std::optional<profile::SecretBytes> ciphertext;
    CredentialEnvelopeError error{CredentialEnvelopeError::None};

    [[nodiscard]] bool sealed() const noexcept
    {
        return ciphertext.has_value() &&
            error == CredentialEnvelopeError::None;
    }
};

[[nodiscard]] CredentialEnvelopeContext credentialEnvelopeContext(
    const StageProfileRequest& request,
    const AgentProfileCandidate& candidate);

[[nodiscard]] std::optional<std::vector<std::uint8_t>>
credentialEnvelopeAssociatedData(
    const CredentialEnvelopeContext& context) noexcept;

[[nodiscard]] CredentialEnvelopeOpenResult openCredentialEnvelope(
    const AgentEncryptionIdentityMaterial& recipient,
    const CredentialEnvelopeContext& context,
    const profile::SecretBytes& ciphertext) noexcept;

[[nodiscard]] CredentialEnvelopeSealResult sealCredentialEnvelope(
    const AgentEncryptionIdentity& recipient,
    const CredentialEnvelopeContext& context,
    const profile::SecretBytes& plaintext) noexcept;

// Exposed to pin the implementation to the RFC 9180 Appendix A vectors.
// Application code should use openCredentialEnvelope instead.
[[nodiscard]] CredentialEnvelopeOpenResult
openHpkeBaseX25519HkdfSha256Aes128Gcm(
    std::span<const std::uint8_t, AgentEncryptionKeyBytes>
        recipientPrivateKey,
    std::span<const std::uint8_t> encapsulationAndCiphertext,
    std::span<const std::uint8_t> info,
    std::span<const std::uint8_t> associatedData) noexcept;

[[nodiscard]] std::string_view credentialEnvelopeErrorCode(
    CredentialEnvelopeError error) noexcept;

} // namespace devour::agent
