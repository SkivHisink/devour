#pragma once

#include <QObject>
#include <QString>

namespace devour::app {

// The log sink has process lifetime; destroying this UI facade never stops it.
class AndroidDiagnostics final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString state READ state NOTIFY changed)
    Q_PROPERTY(QString snapshot READ snapshot NOTIFY changed)
public:
    explicit AndroidDiagnostics(QObject* parent = nullptr);
    [[nodiscard]] QString state() const;
    [[nodiscard]] QString snapshot() const { return snapshot_; }
    Q_INVOKABLE void refresh();
    Q_INVOKABLE bool share();
signals:
    void changed();
private:
    [[nodiscard]] QString nativeSnapshot() const;
    QString directory_;
    QString snapshot_;
};

} // namespace devour::app
