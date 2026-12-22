#pragma once

#ifdef _WIN32
#include "agent/WindowsClientUserContract.h"

namespace devour::agent {

// The service owns the ticket and the key ACL. The exact owner can copy that
// ticket into a write-limited leaf even when service IPC is unavailable.
[[nodiscard]] bool queueWindowsOfflineOwnerStop(std::string_view canonicalSid) noexcept;
void publishWindowsOfflineOwnerStopScope(const WindowsClientUserPolicy&, const protection::JournalRecord&) noexcept;
[[nodiscard]] std::optional<protection::Generation> readWindowsOfflineOwnerStop(
    const WindowsClientUserPolicy&, const protection::JournalRecord&) noexcept;

} // namespace devour::agent
#endif
