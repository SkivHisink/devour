#pragma once

#ifdef _WIN32

#include "client/SelfHostedKeyCatalog.h"

#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

enum class SelfHostedKeyStoreError {
    None,
    NotFound,
    UnsafePath,
    LockFailure,
    ReadFailure,
    InvalidCatalog,
    ProtectFailure,
    UnprotectFailure,
    WriteFailure,
    MutationRejected,
};

struct SelfHostedKeyStoreLoad {
    std::optional<SelfHostedKeyCatalog> catalog;
    SelfHostedKeyStoreError error{SelfHostedKeyStoreError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return catalog.has_value() && error == SelfHostedKeyStoreError::None;
    }
};

// Current Windows user only, with no machine-scope DPAPI or volatile fallback.
// The caller must use a canonical admitted LocalAppData (or test-temp) root.
// Codec plaintext stays in zeroing memory; only DPAPI ciphertext reaches disk.
class WindowsDpapiSelfHostedKeyStore final {
public:
    WindowsDpapiSelfHostedKeyStore(
        std::filesystem::path rootDirectory, std::string catalogId);

    [[nodiscard]] SelfHostedKeyStoreLoad load() noexcept;
    // Read, mutate and persist while holding one cross-process store lock.
    // Rejected operations never publish a partial catalog or lower revision.
    [[nodiscard]] SelfHostedKeyStoreLoad mutate(
        const std::function<bool(SelfHostedKeyCatalog&)>& operation) noexcept;

private:
    [[nodiscard]] SelfHostedKeyStoreLoad loadLocked() noexcept;
    [[nodiscard]] SelfHostedKeyStoreError saveLocked(
        const SelfHostedKeyCatalog& catalog) noexcept;
    [[nodiscard]] std::filesystem::path catalogPath() const;

    std::filesystem::path rootDirectory_;
    std::string catalogId_;
};

[[nodiscard]] std::string_view selfHostedKeyStoreErrorCode(
    SelfHostedKeyStoreError error) noexcept;

} // namespace devour::client

#endif
