#pragma once

#include "profile/SecretBytes.h"
#include "profile/ServerDescription.h"

#include <chrono>
#include <compare>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::profile {

struct SemanticVersion {
    std::uint32_t major{0};
    std::uint32_t minor{0};
    std::uint32_t patch{0};

    [[nodiscard]] auto operator<=>(const SemanticVersion&) const = default;
};

enum class ProfileStrategy {
    Auto,
    Stable,
    Manual,
};

enum class CandidateTransport {
    Udp,
    UdpQuic,
    Tcp,
    TcpTls,
};

enum class CandidateProbePolicy {
    TunnelNativeHttps204,
    // For deployments without region-announcing probe endpoints; see
    // AgentHealthProbePolicy for what this does and does not still verify.
    TunnelNativeHttps204ConnectivityOnly,
};

struct CredentialEnvelope {
    std::uint32_t version{1};
    std::string recipientKeyId;
    SecretBytes ciphertext;
};

struct ProfileCandidate {
    std::string id;
    std::string entryCode;
    std::string faultDomain;
    std::string protocol;
    std::uint32_t priority{0};
    CandidateTransport transport{CandidateTransport::Udp};
    CandidateProbePolicy probePolicy{
        CandidateProbePolicy::TunnelNativeHttps204};
    CredentialEnvelope configEnvelope;
    // Optional directory metadata from the signed manifest. It does not
    // change the tunnel endpoint or failover policy.
    std::string displayName;
    std::string city;
    ServerDescription description;
    std::string countryCode;
    std::string pingHost;
};

struct ExitPolicy {
    std::string region;
    bool serverManagedFailover{true};
};

struct ManifestFailoverPolicy {
    std::uint32_t failureThreshold{2};
    std::chrono::seconds connectGrace{30};
    std::chrono::seconds candidateCooldown{300};
    std::chrono::seconds minimumDwell{60};
    std::uint32_t maxSwitchesPer15Minutes{6};
    bool preemptToPrimary{false};
};

// Schema 2 keeps the schema-1 expires_at meaning intact by using a separate,
// explicit validity model.  offlineUsableUntil is the last instant at which a
// new session may start; continueExistingUntil is only a signed upper bound for
// an already-established tunnel and is additionally capped by local policy.
struct ManifestValidityV2 {
    std::chrono::system_clock::time_point refreshAfter;
    std::chrono::system_clock::time_point notBefore;
    std::chrono::system_clock::time_point notAfter;
    std::chrono::system_clock::time_point offlineUsableUntil;
    std::chrono::system_clock::time_point continueExistingUntil;
    std::uint64_t epoch{0};
    // Signed unpredictable identity of the privileged agent's current boot.
    // It prevents a previously unseen cached version from creating a fresh
    // elapsed-time lease after a reboot and wall-clock rollback.
    std::string bootSessionId;
    // The agent's elapsed sample obtained before the issuance request. Signed
    // with issuedAt, it prevents first staging from restarting cache lifetime.
    std::uint64_t bootElapsedMilliseconds{0U};
};

[[nodiscard]] constexpr bool isValidManifestBootSessionId(
    const std::string_view value) noexcept
{
    if (value.size() != 64U) {
        return false;
    }
    for (const char character : value) {
        if (!((character >= '0' && character <= '9') ||
              (character >= 'a' && character <= 'f'))) {
            return false;
        }
    }
    return true;
}

struct ProfileManifest {
    std::uint32_t schema{1};
    std::string profileId;
    std::string deviceId;
    std::uint64_t version{0};
    std::chrono::system_clock::time_point issuedAt;
    // Schema 1 only. Schema 2 uses validityV2 and never reinterprets this
    // member as one of its distinct signed boundaries.
    std::chrono::system_clock::time_point expiresAt;
    std::optional<ManifestValidityV2> validityV2;
    SemanticVersion minimumClientVersion;
    ProfileStrategy strategy{ProfileStrategy::Auto};
    ExitPolicy exitPolicy;
    ManifestFailoverPolicy failover;
    std::vector<ProfileCandidate> candidates;
};

} // namespace devour::profile
