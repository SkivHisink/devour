#pragma once

#include <QCoreApplication>
#include <QString>

namespace devour::app::cityNames {

// Translate only known geographic names at the presentation boundary. Signed
// profile fields, entry codes and operator-defined display names stay intact.
// Unknown/custom labels are returned byte-for-byte as the original QString.
inline QString localizedDisplay(const QString& value)
{
    struct City {
        const char* name;
        const char* source;
    };
    static constexpr City cities[]{
        {"Novosibirsk", QT_TRANSLATE_NOOP("City", "Novosibirsk")},
        {"Moscow", QT_TRANSLATE_NOOP("City", "Moscow")},
        {"Gdańsk", QT_TRANSLATE_NOOP("City", "Gdańsk")},
        {"Gdansk", QT_TRANSLATE_NOOP("City", "Gdańsk")},
        {"Frankfurt", QT_TRANSLATE_NOOP("City", "Frankfurt")},
        {"Frankfurt am Main", QT_TRANSLATE_NOOP("City", "Frankfurt")},
    };
    const QString lookup = value.trimmed();
    for (const City& city : cities) {
        if (lookup.compare(QString::fromUtf8(city.name), Qt::CaseInsensitive) == 0) {
            return QCoreApplication::translate("City", city.source);
        }
    }
    return value;
}

inline QString display(const QString& value)
{
#if defined(__ANDROID__)
    return localizedDisplay(value);
#else
    // Preserve desktop presentation while Android localizes its mobile UI.
    return value;
#endif
}

} // namespace devour::app::cityNames
