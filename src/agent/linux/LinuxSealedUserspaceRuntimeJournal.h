#pragma once

#include "agent/linux/LinuxSealedRuntimeJournal.h"
#include "agent/linux/LinuxUserspaceTunnelRuntime.h"

#include <memory>
#include <mutex>
#include <string>

namespace devour::agent {

class LinuxSealedUserspaceRuntimeJournal final
    : public ILinuxUserspaceRuntimeJournal {
public:
    LinuxSealedUserspaceRuntimeJournal(
        std::shared_ptr<ILinuxSealedRecordStore> store,
        profile::SecretBytes key,
        std::string guardId);

    [[nodiscard]] LinuxUserspaceRuntimeJournalLoad load() override;
    [[nodiscard]] LinuxUserspaceRuntimeJournalError save(
        const LinuxUserspaceRuntimeJournalRecord& record) override;
    [[nodiscard]] LinuxUserspaceRuntimeJournalError clear(
        const std::string& guardId) override;

private:
    [[nodiscard]] LinuxUserspaceRuntimeJournalLoad loadUnlocked();
    [[nodiscard]] LinuxUserspaceRuntimeJournalError persistUnlocked(
        const LinuxUserspaceRuntimeJournalRecord& record);

    std::shared_ptr<ILinuxSealedRecordStore> store_;
    profile::SecretBytes key_;
    std::string guardId_;
    std::string recordName_;
    std::string recordBinding_;
    std::mutex mutex_;
};

} // namespace devour::agent
