#include "TuiTranslationTests.h"
#include "src/presentation/TranslationService.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QLocale>
#include <QTranslator>

#include <array>
#include <iostream>
#include <stdexcept>

namespace {
using devour::presentation::TranslationService;

void expect(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

void runtimeLanguageSelectionMatchesDesktopPolicy()
{
    expect(TranslationService::selectedLanguage("en", {"fr-FR"}) == "en",
        "runtime language must override the display language");
    expect(TranslationService::selectedLanguage({}, {"fr-FR"}) == "fr",
        "runtime system choice must use the display language");
    expect(TranslationService::selectedLanguage("invalid", {"en-US"}).isEmpty(),
        "unsupported runtime language must be rejected");
    expect(TranslationService::systemLanguage({}) == "ru",
        "absent display language must use the desktop Russian fallback");
    expect(TranslationService::systemLanguage({"ja-JP", "en-US"}) == "ru",
        "unsupported first display language must follow desktop fallback policy");
    expect(TranslationService::systemLanguage({"zh-Hans-CN"}) == "zh",
        "Chinese display language must select the bundled Chinese catalog");
    expect(!TranslationService::isSupportedLanguage({})
            && !TranslationService::isSupportedLanguage("EN")
            && !TranslationService::isSupportedLanguage("../../ru"),
        "language selection must reject noncanonical catalog names");
}

void sevenSharedCatalogsAndProcessLocalSwitching()
{
    struct Language { const char* code; const char* overview; const char* germany; };
    const std::array<Language, 7> languages{{
        {"ru", "Обзор", "Германия"}, {"en", "Overview", "Germany"},
        {"de", "Übersicht", "Deutschland"}, {"fr", "Vue d’ensemble", "Allemagne"},
        {"hi", "अवलोकन", "जर्मनी"}, {"zh", "概览", "德国"},
        {"es", "Resumen", "Alemania"},
    }};
    {
        TranslationService service;
        expect(!service.isInstalled() && service.effectiveLanguage().isEmpty(),
            "new translation service must start detached");
        for (const auto& language : languages) {
            const auto code = QString::fromLatin1(language.code);
            const auto path = QStringLiteral(":/devour/i18n/devour_%1.qm").arg(code);
            expect(QFile::exists(path), "shared compiled catalog resource is absent");
            QTranslator independent;
            expect(independent.load(path), "shared compiled catalog is unreadable");
            expect(independent.translate("Tui", "Overview") == QString::fromUtf8(language.overview),
                "compiled catalog lacks the finished product terminal context");
            expect(independent.translate("Country", "Germany") == QString::fromUtf8(language.germany),
                "shared catalog changed an existing GUI country translation");
            expect(service.apply(code) && service.isInstalled() && service.effectiveLanguage() == code,
                "runtime-selected bundled catalog could not be installed");
            expect(QCoreApplication::translate("Tui", "Overview") == QString::fromUtf8(language.overview),
                "product terminal translation did not follow runtime language");
            expect(QCoreApplication::translate("Country", "Germany") == QString::fromUtf8(language.germany),
                "product terminal must load the same geographic catalog as the GUI");
            expect(QLocale().name().startsWith(code), "process locale did not follow runtime language");
            expect(service.apply(code), "reapplying the same runtime language must be safe");
        }
        expect(service.apply("ru"), "Russian catalog reload failed");
        for (const auto& rejected : {QStringLiteral("ja"), QStringLiteral("EN"), QStringLiteral("../en")}) {
            expect(!service.apply(rejected) && service.effectiveLanguage() == "ru" && service.isInstalled()
                    && QCoreApplication::translate("Tui", "Overview") == QString::fromUtf8("Обзор"),
                "rejected language disturbed the current translator");
        }
        expect(service.apply() && service.effectiveLanguage()
                == TranslationService::systemLanguage(QLocale::system().uiLanguages()),
            "empty runtime language did not select the system display language");
    }
    expect(QCoreApplication::translate("Tui", "Overview") == "Overview",
        "destroying the presentation service must remove its translator");
}
} // namespace

int runTuiTranslationTests()
{
    try {
        runtimeLanguageSelectionMatchesDesktopPolicy();
        sevenSharedCatalogsAndProcessLocalSwitching();
        std::cout << "[PASS] A11 runtime language, seven shared TS/QM resources, GUI catalog preservation, switching\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "[FAIL] A11 translations: " << error.what() << '\n';
        return 1;
    }
}
