#pragma once

#if defined(__ANDROID__) || \
    defined(DEVOUR_ANDROID_STORAGE_HOST_CONTRACT)

#include "agent/mobile/MobileStageProfileStore.h"

#include <memory>
#include <span>
#include <string>

namespace devour::agent::mobile {

class AndroidKeystoreMobileStageProfileBackend final
    : public IMobileStageProfileRecordBackend {
public:
    explicit AndroidKeystoreMobileStageProfileBackend(
        std::string service);
    ~AndroidKeystoreMobileStageProfileBackend() override;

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
