#pragma once
#include "client_runtime/RuntimeCommandTypes.h"
#include <QSettings>
#include <QString>
#include <functional>

namespace devour::client_runtime {
[[nodiscard]] bool supportedSharedLanguage(const QString& language);
[[nodiscard]] QString sharedLanguage(const QSettings& settings);
// The GUI retains its existing signals/translation path. This narrow writer
// uses exactly its existing key and sync, adding only a shared CAS revision.
[[nodiscard]] bool writeSharedLanguage(QSettings&, const QString&, bool remove = false, bool sync = true);
struct RuntimeLanguageSnapshot { QString language; quint64 revision{}; bool available{}; };
class RuntimeLanguagePreferences final {
public:
    using Admission = std::function<bool(const std::function<void()>&)>;
    RuntimeLanguagePreferences(QSettings& settings, Admission admission);
    [[nodiscard]] RuntimeLanguageSnapshot snapshot() const;
    [[nodiscard]] RuntimeCommandResult set(const QString&, quint64 expectedRevision);
private:
    QSettings& settings_;
    Admission admission_;
};
} // namespace devour::client_runtime
