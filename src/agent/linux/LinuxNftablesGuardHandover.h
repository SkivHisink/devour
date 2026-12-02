#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <chrono>

namespace devour::agent {

// Returns the deletion prefix for ONE atomic transaction that also creates
// the replacement guard. Install must never execute the prefix on its own;
// Installed agents supply their boot-local creation receipts. Shape-only
// retirement uses the generation-checked transaction below.
// Deletion uses the observed kernel handle, so a table recreated with the same
// name after observation cannot be silently deleted.
//
// singleSessionHandover is reserved for the serialized privileged backend that
// has stopped its previous engine before preparing another one. The default
// only replaces the target table and preserves independently active WG legs.
[[nodiscard]] std::optional<std::string> linuxNftablesGuardRemovalCommands(
    std::string_view rulesetJson,
    std::string_view targetTable,
    bool singleSessionHandover = false,
    const std::vector<std::uint64_t>* recordedHandles = nullptr) noexcept;

inline constexpr std::string_view LinuxNftablesJournalTable = "devour_journal";
inline constexpr std::string_view LinuxNftablesJournalMarker = "devour-journal:v1";

// An empty transaction means the table was absent, while nullopt means its
// absence or provenance could not be established.
[[nodiscard]] std::optional<std::string> linuxNftablesJournalRemovalCommands(
    std::string_view rulesetJson) noexcept;

// Both inventories must describe the same address family. Only the first
// snapshot can authorize deletions, and the second reports every candidate
// still present, including foreign replacements of a formerly owned handle.
using LinuxNftablesInventory = std::function<std::optional<std::string>()>;
using LinuxNftablesEraseTable = std::function<void(std::uint64_t)>;
[[nodiscard]] std::vector<std::string> restoreLinuxNftablesOwnedTables(bool guards,
    const LinuxNftablesInventory& inventory, const LinuxNftablesEraseTable& erase);

enum class LinuxNftTableProvenance { Ambiguous, LegacyDevour, RecordedDevour };

struct LinuxNftTableIdentity {
    std::string name;
    std::uint64_t handle{};
    LinuxNftTableProvenance provenance{};
    std::string tunnel;
    std::string endpoint{};
};

[[nodiscard]] std::optional<std::vector<LinuxNftTableIdentity>> classifyLinuxNftTables(
    std::string_view json, const std::vector<std::uint64_t>& recorded);
[[nodiscard]] std::optional<std::uint64_t> linuxNftCreatedTableHandle(std::string_view echo, std::string_view name);

using LinuxNftGenerationRead = std::function<std::optional<std::uint32_t>()>;
using LinuxNftCompareErase = std::function<bool(const std::vector<std::uint64_t>&, std::optional<std::uint32_t>)>;
[[nodiscard]] std::vector<std::string> retireLinuxNftTables(std::string_view target,
    const std::vector<LinuxNftTableIdentity>& recorded, const LinuxNftablesInventory& inventory,
    const LinuxNftGenerationRead& generation, const LinuxNftCompareErase& erase,
    const std::function<void(unsigned)>& backoff);

#if defined(__linux__)
[[nodiscard]] bool recordLinuxNftGuardHandle(std::uint64_t handle, std::string_view name);
[[nodiscard]] std::vector<LinuxNftTableIdentity> readLinuxNftGuardHandles();
void forgetLinuxNftGuardHandle(std::uint64_t handle, std::string_view name);
[[nodiscard]] std::optional<std::uint32_t> linuxNftGeneration(std::chrono::steady_clock::time_point deadline);
[[nodiscard]] bool eraseLinuxNftHandles(const std::vector<std::uint64_t>& handles,
    std::optional<std::uint32_t> generation, std::chrono::steady_clock::time_point deadline);
#endif

} // namespace devour::agent
