#pragma once

#include <QObject>
#include <QString>
#include <QVariantList>

#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

namespace devour::app {

enum class WindowsUsersRuntimeError : std::uint8_t {
    None = 0,
    CapabilityUnavailable = 1,
    NotAdministrator = 2,
    InvalidUser = 3,
    NativeLocalUserRequired = 4,
    MachineBusy = 5,
    Limit = 6,
    NativeFailure = 7,
    CommitMismatch = 8,
    Cancelled = 9,
};

struct WindowsUserAccountRow {
    QString sid;
    QString displayName;
    bool allowed{false};
};

struct WindowsUsersRuntimeListResult {
    bool available{false};
    bool administrator{false};
    std::vector<WindowsUserAccountRow> users;
    WindowsUsersRuntimeError error{WindowsUsersRuntimeError::CapabilityUnavailable};
};

class IWindowsUsersRuntime {
public:
    virtual ~IWindowsUsersRuntime() = default;
    [[nodiscard]] virtual WindowsUsersRuntimeListResult listLocalUsers() = 0;
    [[nodiscard]] virtual WindowsUsersRuntimeError applyAllowedUserChange(const QString& sid, bool allow) = 0;
    virtual void cancel() noexcept = 0;
};

class WindowsUsersController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QVariantList users READ users NOTIFY changed)
    Q_PROPERTY(bool administrator READ administrator NOTIFY changed)
    Q_PROPERTY(bool capabilityAvailable READ capabilityAvailable NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool pendingConfirmation READ pendingConfirmation NOTIFY changed)
    Q_PROPERTY(QString pendingSid READ pendingSid NOTIFY changed)
    Q_PROPERTY(QString pendingDisplayName READ pendingDisplayName NOTIFY changed)
    Q_PROPERTY(bool pendingAllow READ pendingAllow NOTIFY changed)
    Q_PROPERTY(QString message READ message NOTIFY changed)
    Q_PROPERTY(QString confirmationToken READ confirmationToken NOTIFY changed)

public:
    explicit WindowsUsersController(std::shared_ptr<IWindowsUsersRuntime> runtime = {}, QObject* parent = nullptr);

    [[nodiscard]] QVariantList users() const;
    [[nodiscard]] bool administrator() const noexcept { return administrator_; }
    [[nodiscard]] bool capabilityAvailable() const noexcept { return capabilityAvailable_; }
    [[nodiscard]] bool busy() const noexcept { return busy_; }
    [[nodiscard]] bool pendingConfirmation() const noexcept { return pending_.has_value(); }
    [[nodiscard]] QString pendingSid() const;
    [[nodiscard]] QString pendingDisplayName() const;
    [[nodiscard]] bool pendingAllow() const noexcept;
    [[nodiscard]] QString message() const { return message_; }
    [[nodiscard]] QString confirmationToken() const;

    Q_INVOKABLE bool reload();
    Q_INVOKABLE bool requestChange(const QString& sid, bool allow);
    Q_INVOKABLE bool confirm(const QString& expectedToken);
    Q_INVOKABLE bool cancel();

signals:
    void changed();

private:
    struct PendingChange {
        QString sid;
        QString displayName;
        bool allow{false};
        quint64 token{0U};
    };

    [[nodiscard]] std::optional<WindowsUserAccountRow> findUser(const QString& sid) const;
    [[nodiscard]] bool canMutateUser(const WindowsUserAccountRow& row, bool allow) const noexcept;
    void setRows(WindowsUsersRuntimeListResult result);
    void setError(WindowsUsersRuntimeError error);
    void clearPending() noexcept;
    [[nodiscard]] QString tokenFor(const PendingChange& pending) const;

    std::shared_ptr<IWindowsUsersRuntime> runtime_;
    std::vector<WindowsUserAccountRow> rows_;
    bool administrator_{false};
    bool capabilityAvailable_{false};
    bool busy_{false};
    quint64 tokenCounter_{1U};
    std::optional<PendingChange> pending_;
    QString message_{QStringLiteral("Управление пользователями Windows недоступно")};
};

} // namespace devour::app
