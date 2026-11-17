#pragma once

#include <QString>
#include <QStringList>

#include <memory>

class QTranslator;

namespace devour::presentation {

// Process-local presentation only. The runtime owns the shared language/CAS
// setting; this service consumes its snapshot and never opens a settings store.
class TranslationService final {
public:
    TranslationService();
    ~TranslationService();
    TranslationService(const TranslationService&) = delete;
    TranslationService& operator=(const TranslationService&) = delete;

    // Runtime language > first OS display language. Empty is the runtime's
    // system-language choice. Rejected input preserves the current translator.
    [[nodiscard]] bool apply(const QString& runtimeLanguage = {});
    [[nodiscard]] QString effectiveLanguage() const;
    [[nodiscard]] bool isInstalled() const noexcept;

    [[nodiscard]] static bool isSupportedLanguage(const QString& language);
    [[nodiscard]] static QString systemLanguage(const QStringList& displayLanguages);
    [[nodiscard]] static QString selectedLanguage(const QString& runtimeLanguage,
        const QStringList& displayLanguages);

private:
    std::unique_ptr<QTranslator> translator_;
    QString effectiveLanguage_;
};

} // namespace devour::presentation
