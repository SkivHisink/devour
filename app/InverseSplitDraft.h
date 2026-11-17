#pragma once

#include <QObject>
#include <QString>
#include <QStringList>
#include <functional>

namespace devour::app {

// Canonical local inverse destination preferences and an offline rule preview.
// The controller optionally admits changes before persisting an active list.
class InverseSplitDraft final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool editable READ editable CONSTANT)
    Q_PROPERTY(bool routingAvailable READ routingAvailable CONSTANT)
    Q_PROPERTY(QStringList entries READ entries NOTIFY changed)
    Q_PROPERTY(bool invalidStoredDraft READ invalidStoredDraft NOTIFY changed)
    Q_PROPERTY(bool mutationPending READ mutationPending NOTIFY mutationPendingChanged)

public:
    static constexpr int MaximumEntries = 100;
    static constexpr int MaximumInputLength = 2048;
    static constexpr int MaximumHostLength = 253;

    // Tests use a private INI file. Empty selects the normal per-user store.
    explicit InverseSplitDraft(QString settingsFile = {}, QObject* parent = nullptr);

    // Pure canonical validation shared by offline console drafts.
    [[nodiscard]] static QString canonicalEntry(const QString& text);
    [[nodiscard]] bool editable() const noexcept;
    [[nodiscard]] bool routingAvailable() const noexcept { return false; }
    [[nodiscard]] QStringList entries() const { return entries_; }
    [[nodiscard]] bool invalidStoredDraft() const noexcept { return invalidStoredDraft_; }
    [[nodiscard]] bool mutationPending() const noexcept { return mutationPending_; }

    // Empty on success; otherwise invalid, duplicate, limit, storage, corrupt,
    // index, busy or unavailable. Only explicit clear() repairs invalid stored data.
    Q_INVOKABLE QString addEntry(const QString& text);
    Q_INVOKABLE QString removeEntry(int index);
    Q_INVOKABLE QString clear();

    // vpn/direct are hypothetical results, never the device's actual route.
    // A domain matches itself and subdomains; IP matching uses prefixes only.
    // Names and addresses are independent: no DNS or automatic www expansion.
    // Input must be one destination (not a CIDR); failures are invalid, corrupt
    // or unavailable. An empty valid draft hypothetically sends all direct.
    Q_INVOKABLE QString previewDestination(const QString& text) const;

signals:
    void changed();
    void mutationPendingChanged();

private:
    friend class SplitTunnelController;
    // Called only after the owner successfully removed this draft's stored key.
    void settingsWereReset();
    [[nodiscard]] QString editError() const;
    [[nodiscard]] bool save(const QStringList& entries);
    [[nodiscard]] QString storeEntries(const QStringList& entries);
    void load();

    QString settingsFile_;
    QStringList entries_;
    bool invalidStoredDraft_{false};
    bool mutationPending_{false};
    std::function<bool()> beginChange_;
    std::function<void()> finishChange_;
    std::function<QString(const QStringList&)> admitChange_;
    std::function<void()> rollbackChange_;
};

} // namespace devour::app
