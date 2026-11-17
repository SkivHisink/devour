#pragma once

#include "agent/TypedProtocolConfigurations.h"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

inline constexpr std::size_t MaximumXrayShareLinkBytes = 16U * 1024U;
inline constexpr std::size_t MaximumXrayShareLabelBytes = 256U;

enum class XrayShareLinkError {
    None,
    Empty,
    TooLarge,
    UnsupportedScheme,
    UnsupportedFormat,
    InvalidEncoding,
    Malformed,
    DuplicateField,
    UnsupportedOption,
    InvalidConfiguration,
};

struct XrayShareLinkParse {
    std::optional<agent::XrayRealityConfiguration> configuration;
    std::string label;
    XrayShareLinkError error{XrayShareLinkError::None};

    [[nodiscard]] bool parsed() const noexcept
    {
        return configuration.has_value() && error == XrayShareLinkError::None;
    }
};

struct Hysteria2ShareLinkParse {
    std::optional<agent::Hysteria2Configuration> configuration;
    std::string label;
    XrayShareLinkError error{XrayShareLinkError::None};

    [[nodiscard]] bool parsed() const noexcept
    {
        return configuration.has_value() && error == XrayShareLinkError::None;
    }
};

// Offline import only: parsing never resolves endpoints, stages credentials or
// grants permission to connect. Accepts v2rayN VMess JSON, Trojan, SIP002
// Shadowsocks and VLESS Reality/verified TLS. Unknown options fail closed.
// Input and returned credentials must never be logged. Diagnostics contain
// only fixed public codes, never fragments of the supplied link.
[[nodiscard]] XrayShareLinkParse parseXrayShareLink(
    std::string_view text) noexcept;

// Uses the same strict URI rules, returning a Hysteria configuration rather
// than coercing a QUIC profile into an Xray entry. Unsupported obfuscation,
// port hopping and TLS options are rejected instead of silently discarded.
[[nodiscard]] Hysteria2ShareLinkParse parseHysteria2ShareLink(
    std::string_view text) noexcept;

[[nodiscard]] std::string_view xrayShareLinkErrorCode(
    XrayShareLinkError error) noexcept;

} // namespace devour::client
