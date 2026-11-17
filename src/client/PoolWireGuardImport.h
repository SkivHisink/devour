#pragma once

#include "profile/SecretBytes.h"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

inline constexpr std::size_t MaximumPoolWireGuardImportBytes = 256U * 1024U;

enum class PoolWireGuardImportError {
    None,
    InvalidConfiguration,
    TooLarge,
    InvalidSections,
    MultiplePeers,
    CommandsForbidden,
    TableForbidden,
    SaveConfigForbidden,
    FwMarkForbidden,
    UnknownField,
    DuplicateField,
    SplitRoutesUnsupported,
    DnsRequired,
    UnsupportedAmneziaField,
    InvalidAmneziaParameters,
    InvalidVpnPayload,
    UnsupportedVpnContainer,
    MultipleVpnConfigurations,
};

struct ImportedPoolWireGuardKey {
    std::string protocol;
    // Fixed public label; imported endpoint/description/key text is never used
    // as metadata that can escape the encrypted catalog.
    std::string label;
    profile::SecretBytes configuration;
};

struct PoolWireGuardImportResult {
    std::optional<ImportedPoolWireGuardKey> key;
    PoolWireGuardImportError error{PoolWireGuardImportError::None};
    [[nodiscard]] bool parsed() const noexcept
    { return key.has_value() && error == PoolWireGuardImportError::None; }
};

// Offline, bounded data import. Accepts one WG/AWG client .conf or an Amnezia
// vpn:// URL carrying exactly one WG/AWG configuration. Never resolves DNS,
// runs commands, adds routes, or requires installer/local-network metadata.
// Caller owns (and must wipe) the input; this parser retains only typed CBOR.
[[nodiscard]] PoolWireGuardImportResult parsePoolWireGuardImport(
    std::string_view text) noexcept;
[[nodiscard]] std::string_view poolWireGuardImportErrorCode(
    PoolWireGuardImportError error) noexcept;

} // namespace devour::client
