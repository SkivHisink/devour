#pragma once

#include <QObject>
#include <QSettings>
#include <QString>

namespace devour::app {

// The interface language on phones, which have no desktop preferences object.
// Empty follows the system display language.
class MobileLanguagePreference final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString language READ language WRITE setLanguage NOTIFY languageChanged)

public:
    explicit MobileLanguagePreference(QObject* parent = nullptr);

    [[nodiscard]] QString language() const { return language_; }
    // An unsupported language changes nothing.
    void setLanguage(const QString& language);
    // For the full reset of the application: back to the system language.
    Q_INVOKABLE bool reset();

signals:
    void languageChanged();

private:
    QSettings settings_;
    QString language_;
};

} // namespace devour::app
