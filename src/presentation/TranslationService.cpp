#include "src/presentation/TranslationService.h"

#include <QCoreApplication>
#include <QLocale>
#include <QResource>
#include <QTranslator>

#include <utility>

// The GUI and console use the same seven catalog files and resource name.
// Global scope keeps Q_INIT_RESOURCE's generated symbol in the global namespace.
static void initializeDevourTranslations()
{
    Q_INIT_RESOURCE(devour_translations);
}

namespace devour::presentation {

TranslationService::TranslationService()
{
    initializeDevourTranslations();
}

TranslationService::~TranslationService()
{
    if (translator_ && QCoreApplication::instance())
        QCoreApplication::removeTranslator(translator_.get());
}

bool TranslationService::isSupportedLanguage(const QString& language)
{
    return language == QStringLiteral("ru") || language == QStringLiteral("en")
        || language == QStringLiteral("de") || language == QStringLiteral("fr")
        || language == QStringLiteral("hi") || language == QStringLiteral("zh")
        || language == QStringLiteral("es");
}

QString TranslationService::systemLanguage(const QStringList& displayLanguages)
{
    if (displayLanguages.isEmpty()) return QStringLiteral("ru");
    // Match AppPreferences' display-language policy, including Russian fallback.
    switch (QLocale(displayLanguages.constFirst()).language()) {
    case QLocale::English: return QStringLiteral("en");
    case QLocale::German: return QStringLiteral("de");
    case QLocale::French: return QStringLiteral("fr");
    case QLocale::Hindi: return QStringLiteral("hi");
    case QLocale::Chinese: return QStringLiteral("zh");
    case QLocale::Spanish: return QStringLiteral("es");
    default: return QStringLiteral("ru");
    }
}

QString TranslationService::selectedLanguage(const QString& runtimeLanguage,
    const QStringList& displayLanguages)
{
    if (!runtimeLanguage.isEmpty())
        return isSupportedLanguage(runtimeLanguage) ? runtimeLanguage : QString{};
    return systemLanguage(displayLanguages);
}

bool TranslationService::apply(const QString& runtimeLanguage)
{
    const auto selected = selectedLanguage(runtimeLanguage, QLocale::system().uiLanguages());
    if (selected.isEmpty() || !QCoreApplication::instance()) return false;
    if (translator_ && selected == effectiveLanguage_) return true;

    auto next = std::make_unique<QTranslator>();
    if (!next->load(QStringLiteral(":/devour/i18n/devour_%1.qm").arg(selected))
        || !QCoreApplication::installTranslator(next.get())) return false;

    if (translator_) QCoreApplication::removeTranslator(translator_.get());
    translator_ = std::move(next);
    effectiveLanguage_ = selected;
    QLocale::setDefault(QLocale(selected));
    return true;
}

QString TranslationService::effectiveLanguage() const { return effectiveLanguage_; }
bool TranslationService::isInstalled() const noexcept { return translator_ != nullptr; }

} // namespace devour::presentation
