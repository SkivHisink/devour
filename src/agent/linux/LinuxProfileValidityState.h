#pragma once

#include "agent/linux/LinuxProfileValidityStore.h"

#include <map>
#include <memory>
#include <optional>

namespace devour::agent {

struct LinuxProfileValidityPrepare {
    std::optional<ProfileValidityLease> lease;
    LocalAgentError error{LocalAgentError::Rejected};
};

// Serialized by the owning backend. Accepted metadata and terminal failures
// survive daemon restart; neither disconnect nor explicit guard release erases it.
class LinuxProfileValidityState final {
public:
    LinuxProfileValidityState(std::shared_ptr<IProfileValidityClock> clock,
                             std::shared_ptr<ILinuxProfileValidityStore> store);
    [[nodiscard]] bool healthy() const noexcept;
    [[nodiscard]] bool observe() noexcept;
    [[nodiscard]] LinuxProfileValidityPrepare prepare(const StageProfileRequest& request);
    [[nodiscard]] bool isCurrent(const std::string& profileId, std::uint64_t version) const noexcept;
    [[nodiscard]] LocalAgentSessionError failure(
        const std::string& profileId, std::uint64_t version) const noexcept;
    [[nodiscard]] bool invalidate(const std::string& profileId,
        std::uint64_t version, LocalAgentSessionError failure) noexcept;

private:
    struct Entry {
        LinuxProfileValidityRecord record;
        ProfileValidityLease lease;
    };
    [[nodiscard]] bool persist() noexcept;
    std::shared_ptr<IProfileValidityClock> clock_;
    std::shared_ptr<ILinuxProfileValidityStore> store_;
    std::map<std::string, Entry> entries_;
    bool healthy_{true};
};

} // namespace devour::agent
