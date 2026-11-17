#pragma once

#include "agent/LocalAgentWire.h"
#include "agent/ProfileValidityLease.h"
#include "agent/linux/LinuxSealedRuntimeJournal.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t MaximumLinuxProfileValidityRecords = 64U;
inline constexpr std::string_view LinuxProfileValidityRecordName =
    "profile-validity-v1";
inline constexpr std::string_view LinuxProfileValidityRecordBinding =
    "devour-linux-profile-validity-v1";

struct LinuxProfileValidityRecord {
    std::string profileId;
    std::uint64_t version{0U};
    std::uint64_t epoch{0U};
    LocalAgentPayloadDigest digest{};
    std::optional<AgentProfileValidity> validity;
    std::optional<ProfileValidityClockSample> anchor;
    std::optional<ProfileValidityClockSample> lastSample;
    std::uint64_t effectiveUnixSeconds{0U};
    LocalAgentSessionError failure{LocalAgentSessionError::None};

    [[nodiscard]] bool operator==(
        const LinuxProfileValidityRecord&) const noexcept = default;
};

class ILinuxProfileValidityStore {
public:
    // A missing record is an empty healthy store; all other failures are nullopt.
    [[nodiscard]] virtual std::optional<std::vector<LinuxProfileValidityRecord>>
    load() = 0;
    [[nodiscard]] virtual bool save(
        const std::vector<LinuxProfileValidityRecord>& records) = 0;
    virtual ~ILinuxProfileValidityStore() = default;
};

// The root daemon owns both the key and the durable atomic backing store.
// This codec authenticates version/digest/clock tombstones without persisting
// credential envelopes. Callers serialize read/modify/write transactions.
class LinuxSealedProfileValidityStore final : public ILinuxProfileValidityStore {
public:
    LinuxSealedProfileValidityStore(
        std::shared_ptr<ILinuxSealedRecordStore> store,
        profile::SecretBytes key);

    [[nodiscard]] std::optional<std::vector<LinuxProfileValidityRecord>>
    load() override;
    [[nodiscard]] bool save(
        const std::vector<LinuxProfileValidityRecord>& records) override;

private:
    std::shared_ptr<ILinuxSealedRecordStore> store_;
    profile::SecretBytes key_;
    std::mutex mutex_;
};

} // namespace devour::agent
