#pragma once

#include "client/SubscriptionReminder.h"

#include <QByteArray>

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <memory>

namespace devour::app {

using SubscriptionNotificationKey = client::SubscriptionReminderKey;

enum class SubscriptionNotificationClaim {
    Claimed, AlreadyClaimed, Busy, Unavailable, InvalidRecord, StorageFailure, Full,
};

class ISubscriptionNotificationLedger {
public:
    virtual ~ISubscriptionNotificationLedger() = default;
    [[nodiscard]] virtual SubscriptionNotificationClaim claim(const SubscriptionNotificationKey&) = 0;
};

enum class SubscriptionLedgerReadError { None, NotFound, Failure, TooLarge };
struct SubscriptionLedgerRead {
    QByteArray bytes;
    SubscriptionLedgerReadError error{SubscriptionLedgerReadError::None};
};

// The default backend uses an explicit local file, QLockFile and QSaveFile.
// This narrow boundary lets offline tests inject lock/read/atomic-store faults
// without platform ACL changes or touching any installed user's state.
class ISubscriptionNotificationLedgerStorage {
public:
    virtual ~ISubscriptionNotificationLedgerStorage() = default;
    [[nodiscard]] virtual SubscriptionNotificationClaim lock(std::chrono::milliseconds timeout) = 0;
    [[nodiscard]] virtual SubscriptionLedgerRead read(std::size_t maximumBytes) = 0;
    [[nodiscard]] virtual bool storeAtomically(const QByteArray& bytes) = 0;
    virtual void unlock() noexcept = 0;
};

struct SubscriptionNotificationLedgerOptions {
    std::filesystem::path filePath;
    std::size_t maximumBytes{64U * 1024U};
    std::size_t maximumCycles{256U};
    std::chrono::milliseconds lockTimeout{0};
    std::shared_ptr<ISubscriptionNotificationLedgerStorage> storage;
};

class SubscriptionNotificationLedger final : public ISubscriptionNotificationLedger {
public:
    explicit SubscriptionNotificationLedger(SubscriptionNotificationLedgerOptions options);
    ~SubscriptionNotificationLedger() override;
    [[nodiscard]] SubscriptionNotificationClaim claim(const SubscriptionNotificationKey&) override;
private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::app
