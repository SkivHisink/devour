#pragma once

#include "agent/linux/LinuxEncryptedJournal.h"
#include "agent/linux/LinuxWireGuardRuntime.h"

#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <vector>

namespace devour::agent {

enum class LinuxSealedRecordStoreError {
    None,
    NotFound,
    InvalidRecord,
    StorageFailure,
};

struct LinuxSealedRecordLoad {
    std::vector<std::uint8_t> record;
    LinuxSealedRecordStoreError error{
        LinuxSealedRecordStoreError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return !record.empty() &&
            error == LinuxSealedRecordStoreError::None;
    }
};

class ILinuxSealedRecordStore {
public:
    [[nodiscard]] virtual LinuxSealedRecordLoad load(
        const std::string& name) = 0;
    [[nodiscard]] virtual LinuxSealedRecordStoreError save(
        const std::string& name,
        std::span<const std::uint8_t> sealedRecord) = 0;
    [[nodiscard]] virtual LinuxSealedRecordStoreError remove(
        const std::string& name) = 0;
    virtual ~ILinuxSealedRecordStore() = default;
};

class LinuxSealedWireGuardRuntimeJournal final
    : public ILinuxWireGuardRuntimeJournal {
public:
    LinuxSealedWireGuardRuntimeJournal(
        std::shared_ptr<ILinuxSealedRecordStore> store,
        profile::SecretBytes key,
        std::string recordName = "wireguard-runtime-v1",
        std::string recordBinding =
            "devour-linux-wireguard-runtime-v1");

    [[nodiscard]] LinuxWireGuardRuntimeJournalLoad load() override;
    [[nodiscard]] LinuxWireGuardRuntimeJournalError save(
        const LinuxWireGuardRuntimeJournalRecord& record) override;
    [[nodiscard]] LinuxWireGuardRuntimeJournalError clear(
        const std::string& interfaceName) override;

private:
    [[nodiscard]] LinuxWireGuardRuntimeJournalLoad loadUnlocked();
    [[nodiscard]] LinuxWireGuardRuntimeJournalError persistUnlocked(
        const std::vector<LinuxWireGuardRuntimeJournalRecord>& records);

    std::shared_ptr<ILinuxSealedRecordStore> store_;
    profile::SecretBytes key_;
    std::string recordName_;
    std::string recordBinding_;
    std::mutex mutex_;
};

} // namespace devour::agent
