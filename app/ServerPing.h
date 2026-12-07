#pragma once

#include <QHash>
#include <QObject>
#include <QQueue>
#include <QStringList>
#include <QVariantMap>
#include <QtQml/qqmlregistration.h>

class QHostAddress;

namespace devour {

class ServerPing : public QObject {
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(bool available READ available CONSTANT)
    Q_PROPERTY(bool running READ running NOTIFY runningChanged)
    Q_PROPERTY(QVariantMap results READ results NOTIFY resultsChanged)

public:
    explicit ServerPing(QObject* parent = nullptr);
    ~ServerPing() override;

    [[nodiscard]] bool available() const;
    [[nodiscard]] bool running() const { return running_; }
    [[nodiscard]] QVariantMap results() const { return results_; }
    Q_INVOKABLE void measure(const QStringList& hosts);

Q_SIGNALS:
    void runningChanged();
    void resultsChanged();

private:
    struct Probe {
        QString host;
        int lookupId{-1};
    };

    void dispatch();
    void startProbe(quint64 id, const QString& host);
    void pingAddress(quint64 id, const QHostAddress& address);
    void complete(quint64 id, int milliseconds);

    const bool available_;
    bool running_{false};
    quint64 nextProbeId_{0};
    QQueue<QString> queued_;
    QHash<quint64, Probe> active_;
    QVariantMap results_;
};

} // namespace devour
