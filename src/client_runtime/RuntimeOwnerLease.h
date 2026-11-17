#pragma once

#include <memory>
#include <string>

namespace devour::client_runtime {

enum class RuntimeOwnerStatus { Acquired, OwnerConflict, Unavailable };

// A held process-wide authority, never a lock-file/state-directory alias.
// Implementations must serialize acquisition and expose loss without takeover.
class RuntimeOwnerLease {
public:
    virtual ~RuntimeOwnerLease() = default;
    [[nodiscard]] virtual bool held() const noexcept = 0;
};

struct RuntimeOwnerAcquisition {
    RuntimeOwnerStatus status{RuntimeOwnerStatus::Unavailable};
    std::unique_ptr<RuntimeOwnerLease> lease;
};

class RuntimeOwnerLeaseProvider {
public:
    virtual ~RuntimeOwnerLeaseProvider() = default;
    // Principal comes from the platform process identity, never frontend input.
    [[nodiscard]] virtual RuntimeOwnerAcquisition acquire() = 0;
};

[[nodiscard]] const char* runtimeOwnerError(RuntimeOwnerStatus status) noexcept;
// Pure canonical SID namespace contract. Invalid/noncanonical input is rejected.
// Production callers obtain the SID from the process primary token.
[[nodiscard]] std::string runtimeOwnerNamespace(const std::string& canonicalSid);

} // namespace devour::client_runtime
