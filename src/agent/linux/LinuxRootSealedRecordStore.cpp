#include "agent/linux/LinuxRootSealedRecordStore.h"

#if defined(__linux__)

#include <utility>

namespace devour::agent {
namespace {

[[nodiscard]] LinuxSealedRecordStoreError mapError(
    const LinuxRootJournalStoreError error) noexcept
{
    switch (error) {
    case LinuxRootJournalStoreError::None:
        return LinuxSealedRecordStoreError::None;
    case LinuxRootJournalStoreError::NotFound:
        return LinuxSealedRecordStoreError::NotFound;
    case LinuxRootJournalStoreError::InvalidName:
    case LinuxRootJournalStoreError::InvalidRecord:
        return LinuxSealedRecordStoreError::InvalidRecord;
    case LinuxRootJournalStoreError::AccessDenied:
    case LinuxRootJournalStoreError::RandomFailure:
    case LinuxRootJournalStoreError::StorageFailure:
        return LinuxSealedRecordStoreError::StorageFailure;
    }
    return LinuxSealedRecordStoreError::StorageFailure;
}

} // namespace

LinuxSealedRecordLoad LinuxRootSealedRecordStore::load(
    const std::string& name)
{
    auto loaded = store_.load(name, waitForLock_);
    return {
        .record = std::move(loaded.record),
        .error = mapError(loaded.error),
    };
}

LinuxSealedRecordStoreError LinuxRootSealedRecordStore::save(
    const std::string& name,
    const std::span<const std::uint8_t> sealedRecord)
{
    return mapError(store_.save(name, sealedRecord));
}

LinuxSealedRecordStoreError LinuxRootSealedRecordStore::remove(
    const std::string& name)
{
    return mapError(store_.remove(name));
}

} // namespace devour::agent

#endif
