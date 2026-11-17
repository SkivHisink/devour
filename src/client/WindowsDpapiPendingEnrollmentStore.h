#pragma once

#ifdef _WIN32

#include "client/PendingEnrollmentStore.h"

#include <filesystem>

namespace devour::client {

class WindowsDpapiPendingEnrollmentStore final
    : public IPendingEnrollmentStore {
public:
    explicit WindowsDpapiPendingEnrollmentStore(
        std::filesystem::path rootDirectory);

    [[nodiscard]] PendingEnrollmentStoreError save(
        const PendingEnrollmentCompletion& pending) override;
    [[nodiscard]] PendingEnrollmentLoad load() override;
    [[nodiscard]] PendingEnrollmentClearDecision clear() override;
    [[nodiscard]] PendingEnrollmentResetDecision resetAuthorized(
        const AuthorizedPendingEnrollmentReset& request) override;

private:
    [[nodiscard]] std::filesystem::path pendingPath() const;

    std::filesystem::path rootDirectory_;
};

} // namespace devour::client

#endif
