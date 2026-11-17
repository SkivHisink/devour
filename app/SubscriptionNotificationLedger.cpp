#include "app/SubscriptionNotificationLedger.h"

#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QSaveFile>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::app {
namespace {

using Json = nlohmann::json;
using Claim = SubscriptionNotificationClaim;
using Stage = client::SubscriptionReminderStage;

bool validAudience(const std::string_view audience)
{
    if (audience.size() != 36U) return false;
    for (std::size_t index = 0; index < audience.size(); ++index) {
        const auto c = audience[index];
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (c != '-') return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return audience[14] >= '1' && audience[14] <= '8' &&
        (audience[19] == '8' || audience[19] == '9' || audience[19] == 'a' || audience[19] == 'b');
}

bool validScope(const std::string_view scope)
{
    return scope.empty() || validAudience(scope);
}

bool validStage(const Stage stage)
{
    return stage == Stage::T3 || stage == Stage::T1 || stage == Stage::T0;
}

bool sameCycle(const SubscriptionNotificationKey& left, const SubscriptionNotificationKey& right)
{
    return left.accountScope == right.accountScope && left.audience == right.audience &&
        left.paidExpiryUnixSeconds == right.paidExpiryUnixSeconds;
}

std::optional<Stage> parseStage(const std::string_view stage)
{
    if (stage == "T-3") return Stage::T3;
    if (stage == "T-1") return Stage::T1;
    if (stage == "T0") return Stage::T0;
    return {};
}

std::optional<std::vector<SubscriptionNotificationKey>> decode(const QByteArray& bytes, const std::size_t maximumCycles)
{
    bool invalid = false;
    std::vector<std::set<std::string>> objectKeys;
    const auto callback = [&](const int depth, const Json::parse_event_t event, Json& parsed) {
        if (depth > 5) invalid = true;
        if (event == Json::parse_event_t::object_start) objectKeys.emplace_back();
        if (event == Json::parse_event_t::key &&
            (objectKeys.empty() || !objectKeys.back().insert(parsed.get<std::string>()).second)) invalid = true;
        if (event == Json::parse_event_t::object_end && !objectKeys.empty()) objectKeys.pop_back();
        return !invalid;
    };
    const auto document = Json::parse(bytes.constData(), bytes.constData() + bytes.size(), callback, false);
    if (invalid || document.is_discarded() || !document.is_object() || document.size() != 2U ||
        !document.contains("schema") || !document.at("schema").is_number_integer() || document.at("schema") != 1 ||
        !document.contains("cycles") || !document.at("cycles").is_array() || document.at("cycles").size() > maximumCycles) return {};
    std::vector<SubscriptionNotificationKey> result;
    for (const auto& row : document.at("cycles")) {
        if (!row.is_object() || row.size() != 4U || !row.contains("account_scope") ||
            !row.contains("audience") || !row.contains("paid_expiry") || !row.contains("highest_stage") ||
            !row.at("account_scope").is_string() || !row.at("audience").is_string() ||
            !row.at("paid_expiry").is_number_integer() || !row.at("highest_stage").is_string()) return {};
        if (row.at("paid_expiry").is_number_unsigned() &&
            row.at("paid_expiry").get<std::uint64_t>() > static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)())) return {};
        const auto stage = parseStage(row.at("highest_stage").get_ref<const std::string&>());
        if (!stage) return {};
        SubscriptionNotificationKey key{
            row.at("account_scope").get<std::string>(), row.at("audience").get<std::string>(),
            row.at("paid_expiry").get<std::int64_t>(), *stage,
        };
        if (!validScope(key.accountScope) || !validAudience(key.audience) ||
            std::ranges::any_of(result, [&key](const auto& known) { return sameCycle(known, key); })) return {};
        result.push_back(std::move(key));
    }
    return result;
}

QByteArray encode(const std::vector<SubscriptionNotificationKey>& keys)
{
    auto cycles = Json::array();
    for (const auto& key : keys) {
        cycles.push_back({{"account_scope", key.accountScope}, {"audience", key.audience},
            {"paid_expiry", key.paidExpiryUnixSeconds}, {"highest_stage", client::subscriptionReminderStageCode(key.stage)}});
    }
    const auto bytes = Json{{"schema", 1}, {"cycles", std::move(cycles)}}.dump() + "\n";
    return QByteArray(bytes.data(), static_cast<qsizetype>(bytes.size()));
}

QString pathText(const std::filesystem::path& path)
{
#ifdef _WIN32
    return QString::fromStdWString(path.native());
#else
    return QString::fromStdString(path.native());
#endif
}

class FileStorage final : public ISubscriptionNotificationLedgerStorage {
public:
    explicit FileStorage(QString path) : path_(std::move(path)), lock_(path_ + QStringLiteral(".lock"))
    {
        // A slow live writer must never lose ownership merely due to age.
        lock_.setStaleLockTime(0);
    }
    Claim lock(const std::chrono::milliseconds timeout) override
    {
        if (lock_.tryLock(static_cast<int>(timeout.count()))) return Claim::Claimed;
        return lock_.error() == QLockFile::LockFailedError ? Claim::Busy : Claim::StorageFailure;
    }
    SubscriptionLedgerRead read(const std::size_t maximumBytes) override
    {
        const QFileInfo info(path_);
        if (info.isSymLink()) return {{}, SubscriptionLedgerReadError::Failure};
        if (!info.exists()) return {{}, SubscriptionLedgerReadError::NotFound};
        if (!info.isFile()) return {{}, SubscriptionLedgerReadError::Failure};
        if (info.size() > static_cast<qint64>(maximumBytes)) return {{}, SubscriptionLedgerReadError::TooLarge};
        QFile file(path_);
        if (!file.open(QIODevice::ReadOnly)) return {{}, SubscriptionLedgerReadError::Failure};
        auto bytes = file.read(static_cast<qint64>(maximumBytes) + 1);
        if (bytes.size() > static_cast<qsizetype>(maximumBytes)) return {{}, SubscriptionLedgerReadError::TooLarge};
        if (file.error() != QFileDevice::NoError || !file.atEnd()) return {{}, SubscriptionLedgerReadError::Failure};
        return {std::move(bytes), SubscriptionLedgerReadError::None};
    }
    bool storeAtomically(const QByteArray& bytes) override
    {
        QSaveFile file(path_);
        file.setDirectWriteFallback(false);
        return file.open(QIODevice::WriteOnly) && file.write(bytes) == bytes.size() && file.commit();
    }
    void unlock() noexcept override { lock_.unlock(); }
private:
    QString path_;
    QLockFile lock_;
};

} // namespace

class SubscriptionNotificationLedger::Impl {
public:
    explicit Impl(SubscriptionNotificationLedgerOptions options) : options_(std::move(options)), storage_(options_.storage)
    {
        if (options_.maximumBytes == 0U || options_.maximumBytes > 64U * 1024U ||
            options_.maximumCycles == 0U || options_.maximumCycles > 256U ||
            options_.lockTimeout < std::chrono::milliseconds{0} || options_.lockTimeout > std::chrono::milliseconds{50})
            throw std::invalid_argument("invalid subscription notification ledger limits");
        if (!storage_ && !options_.filePath.empty() && options_.filePath.is_absolute())
            storage_ = std::make_shared<FileStorage>(pathText(options_.filePath));
    }
    Claim claim(const SubscriptionNotificationKey& key)
    {
        std::scoped_lock inProcess(mutex_);
        if (!validScope(key.accountScope) || !validAudience(key.audience) || !validStage(key.stage)) return Claim::InvalidRecord;
        if (!storage_) return Claim::Unavailable;
        bool locked = false;
        try {
            const auto outcome = storage_->lock(options_.lockTimeout);
            if (outcome != Claim::Claimed) return outcome;
            locked = true;
            const auto read = storage_->read(options_.maximumBytes);
            std::vector<SubscriptionNotificationKey> keys;
            if (read.error == SubscriptionLedgerReadError::None) {
                if (read.bytes.size() > static_cast<qsizetype>(options_.maximumBytes)) {
                    storage_->unlock();
                    return Claim::InvalidRecord;
                }
                const auto decoded = decode(read.bytes, options_.maximumCycles);
                if (!decoded) { storage_->unlock(); return Claim::InvalidRecord; }
                keys = *decoded;
            } else if (read.error != SubscriptionLedgerReadError::NotFound) {
                storage_->unlock();
                return read.error == SubscriptionLedgerReadError::TooLarge ? Claim::InvalidRecord : Claim::StorageFailure;
            }
            auto known = std::ranges::find_if(keys, [&key](const auto& existing) { return sameCycle(existing, key); });
            if (known != keys.end()) {
                if (known->stage >= key.stage) { storage_->unlock(); return Claim::AlreadyClaimed; }
                known->stage = key.stage;
            } else {
                if (keys.size() >= options_.maximumCycles) { storage_->unlock(); return Claim::Full; }
                keys.push_back(key);
            }
            const auto bytes = encode(keys);
            if (bytes.size() > static_cast<qsizetype>(options_.maximumBytes)) { storage_->unlock(); return Claim::Full; }
            const bool stored = storage_->storeAtomically(bytes);
            storage_->unlock();
            return stored ? Claim::Claimed : Claim::StorageFailure;
        } catch (...) {
            if (locked) storage_->unlock();
            return Claim::StorageFailure;
        }
    }
private:
    SubscriptionNotificationLedgerOptions options_;
    std::shared_ptr<ISubscriptionNotificationLedgerStorage> storage_;
    std::mutex mutex_;
};

SubscriptionNotificationLedger::SubscriptionNotificationLedger(SubscriptionNotificationLedgerOptions options)
    : impl_(std::make_unique<Impl>(std::move(options))) { }
SubscriptionNotificationLedger::~SubscriptionNotificationLedger() = default;
SubscriptionNotificationClaim SubscriptionNotificationLedger::claim(const SubscriptionNotificationKey& key)
{ return impl_->claim(key); }

} // namespace devour::app
