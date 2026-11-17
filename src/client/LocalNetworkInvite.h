#pragma once

#include "profile/SecretBytes.h"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

inline constexpr std::size_t MaximumLocalNetworkInviteInputBytes = 256U;
inline constexpr std::size_t LocalNetworkInviteSecretBytes = 32U;

enum class LocalNetworkInviteError {
    None,
    Empty,
    TooLarge,
    Malformed,
    InvalidDeploymentId,
    InvalidEntryCode,
    InvalidNetworkId,
    InvalidBearer,
    InternalFailure,
};

// Move-only because the bearer is secret. Do not log the input or any rendered
// invitation. The public identifiers describe an audience, never a destination.
struct LocalNetworkInvite {
    std::string deploymentId;
    std::string entryCode;
    std::string networkId;
    profile::SecretBytes bearer;
};

struct LocalNetworkInviteParse {
    std::optional<LocalNetworkInvite> invite;
    LocalNetworkInviteError error{LocalNetworkInviteError::None};

    [[nodiscard]] bool parsed() const noexcept
    {
        return invite.has_value() && error == LocalNetworkInviteError::None;
    }
};

// Structural parsing only: no normalization, authentication, entitlement check,
// network access or server discovery. Accepts the exact special key or exact
// devour://local-network/join?invite=<key> QR payload from the v1 contract.
[[nodiscard]] LocalNetworkInviteParse parseLocalNetworkInvite(
    std::string_view input) noexcept;

// The expected deployment and entry must come from an independently trusted
// context. Matching them does not authenticate the bearer or network membership.
[[nodiscard]] bool localNetworkInviteMatchesAudience(
    const LocalNetworkInvite& invite,
    std::string_view expectedDeploymentId,
    std::string_view expectedEntryCode) noexcept;

// Explicit secret-bearing outputs for a share/join boundary only. Invalid
// manually constructed material is rejected. Callers own and must protect the
// returned string; ordinary std::string storage does not wipe itself.
[[nodiscard]] std::optional<std::string> renderLocalNetworkInviteKey(
    const LocalNetworkInvite& invite);
[[nodiscard]] std::optional<std::string> renderLocalNetworkInviteQrPayload(
    const LocalNetworkInvite& invite);

// Fixed public codes only; no error contains any part of the supplied input.
[[nodiscard]] std::string_view localNetworkInviteErrorCode(
    LocalNetworkInviteError error) noexcept;

} // namespace devour::client
