#include "app/MobileLanguagePreference.h"

#include "client_runtime/RuntimeLanguagePreferences.h"

namespace devour::app {

MobileLanguagePreference::MobileLanguagePreference(QObject* const parent)
    : QObject(parent)
    , language_(client_runtime::sharedLanguage(settings_))
{
}

void MobileLanguagePreference::setLanguage(const QString& language)
{
    if (language == language_ || !client_runtime::writeSharedLanguage(settings_, language)) return;
    language_ = language;
    emit languageChanged();
}

bool MobileLanguagePreference::reset()
{
    (void)client_runtime::writeSharedLanguage(settings_, QString{}, true);
    if (!language_.isEmpty()) {
        language_.clear();
        emit languageChanged();
    }
    return settings_.status() == QSettings::NoError;
}

} // namespace devour::app
