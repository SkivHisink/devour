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
    // Part of the reset: deletes the app's and the VPN service's log files and
    // the last shared copy; logging goes on in new files.
    [[nodiscard]] bool erase();
signals:
    void changed();
private:
    [[nodiscard]] bool startNative() const;
    [[nodiscard]] QString nativeSnapshot() const;
    QString directory_;
    QString snapshot_;
};

} // namespace devour::app
