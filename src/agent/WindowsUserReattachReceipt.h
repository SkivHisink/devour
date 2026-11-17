#pragma once

#include "agent/ProtectionState.h"
#include "agent/windows/WindowsUpdateAuthorizationFileIo.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t MaximumWindowsUserReattachReceiptBytes = 16U * 1024U;
inline constexpr std::string_view WindowsUserReattachReceiptMagic = "RBUATTACH1";

using WindowsUserReattachDigest = std::array<std::uint8_t, 32U>;

enum class WindowsUserReattachPhase : std::uint8_t {
    Intent = 1,
    Completed = 2,
};

enum class WindowsUserReattachError : std::uint8_t {
    None = 0,
    NotFound = 1,
    InvalidReceipt = 2,
    InvalidMainRecord = 3,
    StaleGeneration = 4,
    Conflict = 5,
    ProtectedIo = 6,
    ReadbackMismatch = 7,
};

enum class WindowsUserReattachRecoveryAction : std::uint8_t {
    None = 0,
    RetryIntent = 1,
    CommitCompleted = 2,
    CompletedHistory = 3,
};

struct WindowsUserReattachClock {
    protection::Digest32 bootIdDigest{};
    std::uint64_t bootElapsedMs{0U};
    std::uint64_t wallUnixSeconds{0U};
    bool trusted{false};

    [[nodiscard]] bool operator==(const WindowsUserReattachClock&) const noexcept = default;
};

struct WindowsUserReattachReceipt {
    WindowsUserReattachPhase phase{WindowsUserReattachPhase::Intent};
    std::string canonicalSid;
    std::string scopeDigest;
    protection::PrincipalIdentity oldOwner{};
    protection::PrincipalIdentity newOwner{};
    protection::Digest32 processOwnerKey{};
    protection::Generation oldGeneration{};
    protection::Generation newGeneration{};
    WindowsUserReattachClock issuedClock{};
    std::string receiptDigest;

    [[nodiscard]] bool operator==(const WindowsUserReattachReceipt&) const noexcept = default;
};

struct WindowsUserReattachDecodeResult {
    std::optional<WindowsUserReattachReceipt> receipt;
    WindowsUserReattachError error{WindowsUserReattachError::None};

    [[nodiscard]] bool decoded() const noexcept
    { return receipt.has_value() && error == WindowsUserReattachError::None; }
};

struct WindowsUserReattachStoreResult {
    std::optional<WindowsUserReattachReceipt> receipt;
    WindowsUserReattachRecoveryAction action{WindowsUserReattachRecoveryAction::None};
    WindowsUserReattachError error{WindowsUserReattachError::None};

    [[nodiscard]] bool ok() const noexcept
    { return error == WindowsUserReattachError::None; }
};

[[nodiscard]] std::string digestWindowsUserReattachReceipt(const WindowsUserReattachReceipt& receipt);
[[nodiscard]] WindowsUserReattachError validateWindowsUserReattachReceipt(const WindowsUserReattachReceipt& receipt) noexcept;
[[nodiscard]] std::vector<std::uint8_t> encodeWindowsUserReattachReceipt(const WindowsUserReattachReceipt& receipt);
[[nodiscard]] WindowsUserReattachDecodeResult decodeWindowsUserReattachReceipt(std::span<const std::uint8_t> bytes) noexcept;

class WindowsUserReattachReceiptStore final {
public:
    explicit WindowsUserReattachReceiptStore(IWindowsUpdateAuthorizationFileIo& io) noexcept;

    [[nodiscard]] WindowsUserReattachStoreResult load();
    [[nodiscard]] WindowsUserReattachStoreResult beginIntent(const WindowsUserReattachReceipt& intent);
    // Also replaces a superseded unapplied intent when the authenticated
    // complete main record exactly matches the fresh intent's old authority.
    [[nodiscard]] WindowsUserReattachStoreResult replaceUnappliedIntent(
        const WindowsUserReattachReceipt& intent,
        const protection::JournalRecord& mainRecord);
    [[nodiscard]] WindowsUserReattachStoreResult commitCompleted(
        const WindowsUserReattachReceipt& completed,
        const protection::JournalRecord& mainRecord);
    [[nodiscard]] WindowsUserReattachStoreResult recover(const protection::JournalRecord& mainRecord);

private:
    IWindowsUpdateAuthorizationFileIo& io_;
};

} // namespace devour::agent

