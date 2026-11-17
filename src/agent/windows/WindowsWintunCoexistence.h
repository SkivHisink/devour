#pragma once
#ifdef _WIN32
#include <string_view>
namespace devour::agent {
// Admits driver packages at least as new as the one embedded in the pinned
// wintun.dll (DriverVer 0.14.0.0), compared as a four-part version.
[[nodiscard]] bool windowsWintunVersionAdmitted(std::wstring_view version) noexcept;
// Read-only SetupAPI inventory. Every foreign PRESENT Wintun adapter is
// protected, including a down/unused adapter: a shared driver upgrade can
// restart it, and the library's legacy cleanup can remove old ones. Missing
// or unreadable version evidence refuses new creation. Fixed Devour adapter
// GUIDs are excluded; no adapter/driver is opened, installed, updated,
// disabled, or deleted by this preflight.
[[nodiscard]] bool windowsWintunDriverCompatible() noexcept;
} // namespace devour::agent
#endif
