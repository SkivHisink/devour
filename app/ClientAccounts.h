#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace devour::app {

// One access key held by this device, as the keys list shows it. The key
// itself never leaves its own credential store; this is only what the user
// recognises it by, remembered from the last time it was the active one.
struct ClientAccount {
    // Empty for the slot every install starts with (the client root itself).
    std::string id;
    std::string title;
    // Two-letter language code -> plan title, as the operator names it.
    std::vector<std::pair<std::string, std::string>> titles;
    std::int64_t expiresAtUnixSeconds{0};
    std::string exitRegion;
    bool enrolled{false};
};

// The access keys activated on this device. Each key is a device of its own
// to the service, with its own credentials, profile and caches in its own
// directory; exactly one is active, and the client lifecycle runs on that
// one. Switching only changes which directory the next lifecycle runtime is
// composed from. Thread-safe: the lifecycle worker and the UI share it.
class ClientAccounts final {
public:
    // Accounts are at most this many; one key per plan covers every use the
    // keys list is meant for.
    static constexpr std::size_t MaximumAccounts = 16U;

    explicit ClientAccounts(std::filesystem::path rootDirectory,
        std::function<bool(const std::function<void()>&)> storageMutationAdmission = {});

    [[nodiscard]] std::filesystem::path activeDirectory() const;
    [[nodiscard]] std::string activeId() const;
    [[nodiscard]] std::vector<ClientAccount> list() const;
    [[nodiscard]] std::size_t size() const;
    [[nodiscard]] bool indexReadable() const;
    [[nodiscard]] std::string storageError() const;
    // Explicit recovery of an admitted corrupt local index only. Old account
    // stores remain untouched; a verified encrypted backup precedes a fresh
    // UUID scope and the atomic replacement index.
    [[nodiscard]] bool canResetLocalIndex() const;
    bool resetLocalIndex();

    // A new, empty slot (not active). Empty when the list is full or its
    // directory cannot be created.
    [[nodiscard]] std::string create();
    bool setActive(const std::string& id);
    // Drops the slot and deletes its directory. The original slot keeps its
    // directory (it is the client root); only its list entry goes.
    bool remove(const std::string& id);
    // Remembers how the active key looks in the list.
    bool describe(const ClientAccount& description);

private:
    [[nodiscard]] std::filesystem::path directoryOf(const std::string& id) const;
    void load();
    bool save(bool indexLockHeld = false);

    std::filesystem::path root_;
    std::function<bool(const std::function<void()>&)> storageMutationAdmission_;
    mutable std::mutex mutex_;
    std::vector<ClientAccount> accounts_;
    std::string active_;
    bool indexReadable_{true};
    bool resettableIndex_{false};
    std::vector<std::uint8_t> resetIndexBytes_;
    std::string storageError_;
};

} // namespace devour::app
