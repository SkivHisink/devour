#include "app/CityNames.h"

#include <QCoreApplication>
#include <QTranslator>

#include <array>
#include <iostream>

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    if (argc != 2) return 2;
    struct Locale {
        const char* code;
        const char* novosibirsk;
        const char* moscow;
        const char* gdansk;
        const char* frankfurt;
    };
    constexpr std::array locales{
        Locale{"ru", "Новосибирск", "Москва", "Гданьск", "Франкфурт"},
        Locale{"en", "Novosibirsk", "Moscow", "Gdańsk", "Frankfurt"},
        Locale{"de", "Nowosibirsk", "Moskau", "Danzig", "Frankfurt"},
        Locale{"fr", "Novossibirsk", "Moscou", "Gdańsk", "Francfort"},
        Locale{"hi", "नोवोसिबिर्स्क", "मॉस्को", "ग्दान्स्क", "फ्रैंकफ़र्ट"},
        Locale{"zh", "新西伯利亚", "莫斯科", "格但斯克", "法兰克福"},
        Locale{"es", "Novosibirsk", "Moscú", "Gdansk", "Fráncfort"},
    };
    int failures = 0;
    int assertions = 0;
    const auto check = [&](bool condition, const char* description) {
        ++assertions;
        if (!condition) {
            ++failures;
            std::cerr << "FAIL " << description << '\n';
        }
    };
    for (const Locale& locale : locales) {
        QTranslator translator;
        check(translator.load(QString::fromLocal8Bit(argv[1]) +
            QStringLiteral("/devour_%1.qm").arg(QString::fromLatin1(locale.code))), "catalog load");
        check(QCoreApplication::installTranslator(&translator), "install catalog");
        using devour::app::cityNames::localizedDisplay;
        check(localizedDisplay(QStringLiteral("Novosibirsk")) == QString::fromUtf8(locale.novosibirsk), "Novosibirsk");
        check(localizedDisplay(QStringLiteral(" Moscow ")) == QString::fromUtf8(locale.moscow), "Moscow normalized lookup");
        check(localizedDisplay(QStringLiteral("Gdańsk")) == QString::fromUtf8(locale.gdansk), "Gdańsk");
        check(localizedDisplay(QStringLiteral("gdansk")) == QString::fromUtf8(locale.gdansk), "Gdansk ASCII alias");
        check(localizedDisplay(QStringLiteral("Frankfurt")) == QString::fromUtf8(locale.frankfurt), "Frankfurt");
        check(localizedDisplay(QStringLiteral("Frankfurt am Main")) == QString::fromUtf8(locale.frankfurt), "Frankfurt long alias");
        check(localizedDisplay(QStringLiteral("ENX-01")) == QStringLiteral("ENX-01"), "operator code preserved");
        check(localizedDisplay(QStringLiteral("  Custom city / 7  ")) == QStringLiteral("  Custom city / 7  "), "unknown label preserved");
        check(localizedDisplay(QStringLiteral("")) == QStringLiteral(""), "empty label preserved");
        check(localizedDisplay(QStringLiteral("Moscow private node")) == QStringLiteral("Moscow private node"), "custom geographic label preserved");
#if !defined(__ANDROID__)
        check(devour::app::cityNames::display(QStringLiteral(" Moscow ")) ==
            QStringLiteral(" Moscow "), "desktop presentation preserved");
#endif
        QCoreApplication::removeTranslator(&translator);
    }
    std::cout << "City names: " << assertions - failures << '/' << assertions << " PASS\n";
    return failures ? 1 : 0;
}
