#pragma once

#if defined(__APPLE__)

#include "client/PendingEnrollmentStore.h"
#include "client/apple/AppleKeychainRecordStore.h"

#include <string>

namespace devour::client {

// Stores resumable enrolment private material in one data-protection Keychain
// item. Use the same access group as the owning app/Network Extension pair.
class AppleKeychainPendingEnrollmentStore final
    : public IPendingEnrollmentStore {
public:
    explicit AppleKeychainPendingEnrollmentStore(
        std::string service,
        std::string accessGroup = {});

    [[nodiscard]] PendingEnrollmentStoreError save(
        const PendingEnrollmentCompletion& pending) override;
    [[nodiscard]] PendingEnrollmentLoad load() override;
    [[nodiscard]] PendingEnrollmentClearDecision clear() override;
    [[nodiscard]] PendingEnrollmentResetDecision resetAuthorized(
        const AuthorizedPendingEnrollmentReset& request) override;

private:
    apple::AppleKeychainRecordStore recordStore_;
};

} // namespace devour::client

#endif
