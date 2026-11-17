#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace devour::agent {

// Returns the deletion prefix for ONE atomic transaction that also creates
// the replacement guard. Install must never execute the prefix on its own;
// explicit ReleaseProtection may use it after validating its exact plan. Only complete,
// exact Devour rule sets are eligible; table names alone prove no ownership.
// Deletion uses the observed kernel handle, so a table recreated with the same
// name after observation cannot be silently deleted.
//
// singleSessionHandover is reserved for the serialized privileged backend that
// has stopped its previous engine before preparing another one. The default
// only replaces the target table and preserves independently active WG legs.
[[nodiscard]] std::optional<std::string> linuxNftablesGuardRemovalCommands(
    std::string_view rulesetJson,
    std::string_view targetTable,
    bool singleSessionHandover = false) noexcept;

} // namespace devour::agent
