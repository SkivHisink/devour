#pragma once
#include <string_view>
namespace devour::agent {
// Executed only in a future owner-authorized elevated update. This entry point
// is never called by offline tests. Empty production pins return before IO.
int runWindowsUpdateVerifier(std::string_view operationId) noexcept;
} // namespace devour::agent
