#pragma once

#include <QObject>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVariantList>
#include <functional>

namespace devour::app {

// Local application preferences. Active edits are admitted by the controller
// before persistence; loading an old draft never activates routing.
class ApplicationSplitDraft final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool editable READ editable CONSTANT)
    Q_PROPERTY(bool routingAvailable READ routingAvailable NOTIFY changed)
    Q_PROPERTY(QString mode READ mode NOTIFY changed)
    Q_PROPERTY(QStringList entries READ entries NOTIFY changed)
    Q_PROPERTY(QStringList unavailableEntries READ unavailableEntries NOTIFY changed)
    Q_PROPERTY(bool invalidStoredDraft READ invalidStoredDraft NOTIFY changed)
    Q_PROPERTY(bool mutationPending READ mutationPending NOTIFY mutationPendingChanged)

public:
    static constexpr int MaximumEntries = 100;
    static constexpr int MaximumPathLength = 1024;

    // Tests use a private INI file. Empty selects the normal per-user store.
    explicit ApplicationSplitDraft(QString settingsFile = {}, QObject* parent = nullptr);

    // Pure syntax validation; never probes a file or enumerates processes.
    [[nodiscard]] static QString canonicalExecutable(const QString& text);
    [[nodiscard]] bool editable() const noexcept;
    [[nodiscard]] bool routingAvailable() const noexcept { return routingAvailable_; }
    [[nodiscard]] QString mode() const { return mode_; }
    [[nodiscard]] QStringList entries() const { return entries_; }
    [[nodiscard]] QStringList unavailableEntries() const;
    [[nodiscard]] bool invalidStoredDraft() const noexcept { return invalidStoredDraft_; }
    [[nodiscard]] bool mutationPending() const noexcept { return mutationPending_; }

    // Empty on success; otherwise invalid, duplicate, limit, mode, storage,
    // corrupt, index, busy or unavailable. An invalid stored value requires clear().
    Q_INVOKABLE QString setMode(const QString& mode);
    Q_INVOKABLE QString addExecutable(const QString& path);
    // A file chosen in the system dialog: the local path in long-name form,
    // then the same checks as addExecutable.
    Q_INVOKABLE QString addExecutableFile(const QUrl& file);
    Q_INVOKABLE QString removeEntry(int index);
    Q_INVOKABLE QString clear();

    // Programs running in this user's session whose path can be read, as
    // {name, path} maps sorted by name. Windows components, Store apps,
    // programs whose path cannot be read and this process are left out.
    // Empty off Windows.
    Q_INVOKABLE QVariantList runningApplications() const;
    // The filter and order behind runningApplications(), exposed for tests.
    [[nodiscard]] static QVariantList runningApplicationChoices(
        const QStringList& paths, const QString& windowsDirectory);

signals:
    void changed();
    void mutationPendingChanged();

private:
    friend class SplitTunnelController;
    // Called only after the owner successfully removed the entire settings group.
    void settingsWereReset();
    [[nodiscard]] QString editError() const;
    [[nodiscard]] bool save(const QString& mode, const QStringList& entries);
    [[nodiscard]] QString store(const QString& mode, const QStringList& entries);
    void load();

    QString settingsFile_;
    QString mode_{QStringLiteral("exclude")};
    QStringList entries_;
    bool invalidStoredDraft_{false};
    bool mutationPending_{false};
    std::function<bool()> beginChange_;
    std::function<void()> finishChange_;
    bool routingAvailable_{false};
    std::function<QString(const QString&, const QStringList&)> admitChange_;
    std::function<void()> rollbackChange_;
    std::function<bool()> active_;
};

} // namespace devour::app
