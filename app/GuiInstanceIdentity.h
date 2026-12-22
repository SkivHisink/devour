#pragma once

#include <QString>
#include <QtGlobal>

#include <functional>
#include <optional>

namespace devour::app {

// Windows account names are neither unique across domains nor tied to the
// desktop that launched the GUI. These are values from the process token.
struct GuiInstanceIdentity {
    QString userSid;
    quint32 sessionId{0U};
};

struct GuiInstanceScope {
    QString serverName;

    [[nodiscard]] bool enabled() const noexcept { return !serverName.isEmpty(); }
    // A failed identity query must leave a usable window in this desktop,
    // including when a saved sign-in preference would otherwise hide it.
    [[nodiscard]] bool requiresVisibleWindow() const noexcept { return !enabled(); }
};

using GuiInstanceIdentityProbe =
    std::function<std::optional<GuiInstanceIdentity>()>;

// Pure builder and probe adapter: tests pass token-shaped SID/session values
// without querying a real account or interactive session.
[[nodiscard]] QString guiInstanceServerName(const GuiInstanceIdentity& identity);
[[nodiscard]] GuiInstanceScope guiInstanceScope(const GuiInstanceIdentityProbe& probe);

// Windows uses TOKEN_USER and TokenSessionId from the current process token.
// Other desktop platforms retain the existing user-based endpoint name.
[[nodiscard]] GuiInstanceScope currentGuiInstanceScope();

#ifdef _WIN32
[[nodiscard]] std::optional<GuiInstanceIdentity> currentWindowsGuiIdentity();
#endif

} // namespace devour::app
