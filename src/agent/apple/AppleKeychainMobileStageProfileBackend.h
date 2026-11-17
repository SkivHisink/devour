#pragma once

#if defined(__APPLE__)

#include "agent/mobile/MobileStageProfileStore.h"

#include <memory>
#include <span>
#include <string>

namespace devour::agent::mobile {

class AppleKeychainMobileStageProfileBackend final
    : public IMobileStageProfileRecordBackend {
public:
    AppleKeychainMobileStageProfileBackend(
        std::string service,
        std::string accessGroup);
    ~AppleKeychainMobileStageProfileBackend() override;

    [[nodiscard]] MobileStageProfileBackendLoad load() override;
    [[nodiscard]] MobileStageProfileBackendError addIfAbsent(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> binding) override;
    [[nodiscard]] MobileStageProfileBackendError
    replaceIfBindingMatches(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> expectedBinding,
        std::span<const std::uint8_t> replacementBinding) override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::agent::mobile

#endif
