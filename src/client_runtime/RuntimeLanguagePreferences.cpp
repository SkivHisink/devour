#include "client_runtime/RuntimeLanguagePreferences.h"
#include <limits>
namespace devour::client_runtime {
namespace {
bool languageRevision(const QSettings& settings, quint64& revision)
{
    const auto stored = settings.value(QStringLiteral("app/languageRevision"), QStringLiteral("0")).toString();
    bool ok = false; revision = stored.toULongLong(&ok);
    return ok && QString::number(revision) == stored;
}
}
bool supportedSharedLanguage(const QString& language)
{
    return language.isEmpty() || language == QStringLiteral("en") || language == QStringLiteral("ru") ||
        language == QStringLiteral("de") || language == QStringLiteral("fr") || language == QStringLiteral("hi") ||
        language == QStringLiteral("zh") || language == QStringLiteral("es");
}
QString sharedLanguage(const QSettings& settings)
{
    const auto value = settings.value(QStringLiteral("app/language")).toString();
    return supportedSharedLanguage(value) ? value : QString{};
}
bool writeSharedLanguage(QSettings& settings, const QString& language, bool remove, bool sync)
{
    if (!supportedSharedLanguage(language) || (!remove && language == sharedLanguage(settings))) return false;
    quint64 revision{}; const auto ok = languageRevision(settings, revision);
    if (remove) settings.remove(QStringLiteral("app/language"));
    else settings.setValue(QStringLiteral("app/language"), language);
    if (ok && revision < (std::numeric_limits<quint64>::max)())
        settings.setValue(QStringLiteral("app/languageRevision"), QString::number(revision + 1U));
    if (sync) settings.sync();
    return true;
}
RuntimeLanguagePreferences::RuntimeLanguagePreferences(QSettings& settings, Admission admission)
    : settings_(settings), admission_(std::move(admission)) {}
RuntimeLanguageSnapshot RuntimeLanguagePreferences::snapshot() const
{
    quint64 revision{}; const auto ok = languageRevision(settings_, revision);
    return {sharedLanguage(settings_), revision, ok && settings_.status() == QSettings::NoError};
}
RuntimeCommandResult RuntimeLanguagePreferences::set(const QString& language, quint64 expectedRevision)
{
    RuntimeCommandResult result{RuntimeCommandStatus::Rejected, "language_owner_required", "app/AppPreferences.cpp:160"};
    if (!supportedSharedLanguage(language)) { result.status = RuntimeCommandStatus::InvalidRequest; result.reason = "unsupported_language"; return result; }
    try {
        const auto admitted = admission_ && admission_([&] {
            const auto before = snapshot(); result.revision = before.revision;
            if (!before.available) { result.status = RuntimeCommandStatus::Unavailable; result.reason = "language_store_unavailable"; return; }
            if (before.revision != expectedRevision) { result.status = RuntimeCommandStatus::StaleRevision; result.reason = "language_revision_changed"; return; }
            if (before.language != language) {
                if (before.revision == (std::numeric_limits<quint64>::max)()) {
                    result.status = RuntimeCommandStatus::Unavailable; result.reason = "language_revision_exhausted"; return;
                }
                (void)writeSharedLanguage(settings_, language);
                const auto after = snapshot(); result.revision = after.revision;
                if (!after.available || after.language != language || after.revision != before.revision + 1U) {
                    result.status = RuntimeCommandStatus::OutcomeUnknown; result.reason = "language_write_unconfirmed"; return;
                }
            }
            result.status = RuntimeCommandStatus::Completed; result.reason = "language_saved";
            result.payload = {{"language", language}, {"language_revision", QString::number(result.revision)}};
        });
        if (!admitted) {
            result.status = result.accepted() ? RuntimeCommandStatus::OutcomeUnknown : RuntimeCommandStatus::Rejected;
            result.reason = "language_owner_lost";
        }
    } catch (...) { result.status = RuntimeCommandStatus::OutcomeUnknown; result.reason = "language_store_failure"; }
    return result;
}
} // namespace devour::client_runtime
