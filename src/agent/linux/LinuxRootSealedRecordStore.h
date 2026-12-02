#pragma once

#if defined(__linux__)

#include "agent/linux/LinuxRootJournalStore.h"
#include "agent/linux/LinuxSealedRuntimeJournal.h"

namespace devour::agent {

class LinuxRootSealedRecordStore final : public ILinuxSealedRecordStore {
public:
    explicit LinuxRootSealedRecordStore(bool waitForLock = true) : waitForLock_(waitForLock) {}
    [[nodiscard]] LinuxSealedRecordLoad load(
        const std::string& name) override;
    [[nodiscard]] LinuxSealedRecordStoreError save(
        const std::string& name,
        std::span<const std::uint8_t> sealedRecord) override;
    [[nodiscard]] LinuxSealedRecordStoreError remove(
        const std::string& name) override;

private:
    LinuxRootJournalStore store_;
    bool waitForLock_;
};

} // namespace devour::agent

#endif
