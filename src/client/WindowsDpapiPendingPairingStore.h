#pragma once

#ifdef _WIN32

#include "client/PendingPairingStore.h"

#include <filesystem>

namespace devour::client {

class WindowsDpapiPendingPairingStore final : public IPendingPairingStore {
public:
    explicit WindowsDpapiPendingPairingStore(
        std::filesystem::path rootDirectory);

    [[nodiscard]] PendingPairingStoreError save(
        const PendingPairingRecord& pending) override;
    [[nodiscard]] PendingPairingLoad load() override;
    [[nodiscard]] PendingPairingClearDecision clear(
        std::string_view expectedClaimIdempotencyKey,
        std::string_view expectedCompletionIdempotencyKey) override;

private:
    [[nodiscard]] std::filesystem::path pendingPath() const;

    std::filesystem::path rootDirectory_;
};

} // namespace devour::client

#endif
