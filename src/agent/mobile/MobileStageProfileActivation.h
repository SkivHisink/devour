#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/ProfileValidityLease.h"
#include "agent/WireGuardConfiguration.h"
#include "client/DeviceCredentialStore.h"
#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace devour::agent::mobile {

inline constexpr std::size_t MobileRouteTokenBytes = 16U;

struct MobileEndpointPreparation {
    WireGuardIpAddress address;
    profile::SecretBytes routeToken;
};

class IMobileEndpointPreparer {
public:
    // The platform implementation must bind this activation attempt to one
    // observed eligible non-VPN underlay. It resolves a hostname through that
    // underlay when present and returns an opaque one-use route capability.
    // It must not log or persist the hostname, address, or token.
    [[nodiscard]] virtual std::optional<
        MobileEndpointPreparation>
    prepare(
        const WireGuardEndpoint& signedEndpoint,
        std::optional<std::string_view> hostname) noexcept = 0;
    virtual ~IMobileEndpointPreparer() = default;
};

using MobileWireGuardEndpointPreparation = MobileEndpointPreparation;
using IMobileWireGuardEndpointPreparer = IMobileEndpointPreparer;

enum class MobileStageProfileActivationError {
    None,
    ProfileUnavailable,
    RecoveryRejected,
    InvalidSelection,
    CredentialUnavailable,
    CredentialMismatch,
    CiphertextRejected,
    UnsupportedProtocol,
    ConfigurationRejected,
    EndpointPreparationUnavailable,
    HandoffRejected,
    ProfileNotYetValid,
    ProfileExpired,
    ClockUntrusted,
};

struct MobileStageProfileActivationResult {
    std::optional<profile::SecretBytes> handoff;
    profile::SecretBytes routeToken;
    MobileStageProfileActivationError error{
        MobileStageProfileActivationError::None};

    [[nodiscard]] bool activated() const noexcept
    {
        return handoff.has_value() &&
            routeToken.size() == MobileRouteTokenBytes &&
            error == MobileStageProfileActivationError::None;
    }
};

// Reopens exactly the selected HPKE candidate immediately before a platform
// activation attempt. The returned value is one RBPH0001/RBPH0002 secret-bearing
// handoff. It contains RBMH0001 for WireGuard or strict typed CBOR for another
// executable protocol, but no hostname or profile metadata crosses the
// platform boundary outside the sealed payload.
[[nodiscard]] MobileStageProfileActivationResult activateMobileStageProfile(
    const StageProfileRequest& request,
    const LocalAgentSessionSelection& selection,
    client::IDeviceCredentialStore& credentialStore,
    IMobileWireGuardEndpointPreparer& endpointPreparer,
    ProfileValidityLease* validityLease = nullptr,
    const AgentEncryptionIdentityMaterial* agentIdentity = nullptr) noexcept;

[[nodiscard]] std::string_view mobileStageProfileActivationErrorCode(
    MobileStageProfileActivationError error) noexcept;

} // namespace devour::agent::mobile
