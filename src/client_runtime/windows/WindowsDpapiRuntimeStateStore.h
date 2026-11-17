#pragma once
#ifdef _WIN32
#include "client_runtime/RuntimeStateTransaction.h"
#include <filesystem>

namespace devour::client_runtime {
// Compiled A4 adapter. Real current-user DPAPI restart/identity proof is A7/A12.
class WindowsDpapiRuntimeStateStore final : public IRuntimeStateStorage {
public:
    explicit WindowsDpapiRuntimeStateStore(std::filesystem::path root);
    [[nodiscard]] RuntimeStateBytes read() override;
    [[nodiscard]] RuntimeStateError compareExchange(std::span<const std::uint8_t>,
        std::span<const std::uint8_t>) override;
private:
    std::filesystem::path root_;
    std::mutex mutex_;
};
} // namespace devour::client_runtime
#endif
