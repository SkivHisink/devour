#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace devour::client_runtime {

// Metadata only: no access key, credential, profile body, or native command.
struct RuntimeConnectionBinding {
    std::string accountId, profileId, deviceId;
    std::uint64_t manifestVersion{};
    std::string route, protocol;
    bool operator==(const RuntimeConnectionBinding&) const = default;
};

// This complete expected receipt is committed BEFORE the native boundary.
// An observation with any omitted/different field cannot adopt an operation.
struct RuntimeConnectionReceipt {
    std::string operationId;
    RuntimeConnectionBinding binding;
    std::uint64_t requestGeneration{}, coreGeneration{}, serviceGeneration{};
    std::string principalId, machineId, selectionId, sessionId;
    bool operator==(const RuntimeConnectionReceipt&) const = default;
};

struct DesiredConnectionState {
    bool connected{};
    std::uint64_t revision{};
    std::string operationId;
    RuntimeConnectionBinding binding;
    std::optional<RuntimeConnectionReceipt> expectedReceipt;
    bool operator==(const DesiredConnectionState&) const = default;
};

[[nodiscard]] bool validRuntimeBinding(const RuntimeConnectionBinding&) noexcept;
[[nodiscard]] bool validRuntimeReceipt(const RuntimeConnectionReceipt&) noexcept;

} // namespace devour::client_runtime
