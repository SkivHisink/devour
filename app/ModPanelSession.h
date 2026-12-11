#pragma once

#include <QHash>
#include <QJsonObject>
#include <QProcess>
#include <QTimer>
#include <QVariantMap>

namespace devour::app {

class ModPanelSession final : public QObject {
    Q_OBJECT
public:
    explicit ModPanelSession(QObject* parent);
    ~ModPanelSession() override;

    void start(const QString& path);
    void sendEvent(const QString& id, const QVariant& value);
    void closeInput();
    void shutdown();
    [[nodiscard]] bool failed() const { return !error_.isEmpty(); }
    [[nodiscard]] QVariantMap snapshot() const;

signals:
    void changed();

private:
    void readOutput();
    bool applyLayout(const QJsonObject& message);
    bool applyState(const QJsonObject& message);
    void fail(QString error);

    QProcess process_;
    QTimer startup_;
    QByteArray pending_;
    QString title_;
    QString error_;
    QVariantList rows_;
    QVariantMap state_;
    QHash<QString, QString> kinds_;
    bool ready_{false};
    bool closing_{false};
};

} // namespace devour::app
