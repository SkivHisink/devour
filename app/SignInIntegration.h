#pragma once

#include <QString>
#include <QVariant>

#include <functional>
#include <optional>

namespace devour::app {

struct SignInState {
    bool registered{false};
    bool blocked{false};
};

struct SignInIntegration {
    bool defaultOn{false};
    std::function<SignInState()> read;
    // Automatic enable preserves desktop vetoes and existing usable registrations.
    // Explicit enable can replace them.
    std::function<bool(bool enabled, bool explicitChoice)> write;
};

[[nodiscard]] bool isCanonicalMsiExecutable(const QString& executable, const QString& programFiles);
[[nodiscard]] bool isCanonicalMsiInstall();
[[nodiscard]] SignInIntegration nativeSignInIntegration();

struct WindowsSignInRegistry {
    enum class Entry { Run, StartupApproved };
    // nullopt means an I/O error. An invalid QVariant means the value is absent.
    std::function<std::optional<QVariant>(Entry)> read;
    std::function<bool(Entry, const QVariant&)> write;
};

[[nodiscard]] SignInIntegration windowsSignInIntegration(
    WindowsSignInRegistry registry, const QString& executable, bool canonical);
[[nodiscard]] SignInIntegration xdgSignInIntegration(const QString& launcher);

} // namespace devour::app
