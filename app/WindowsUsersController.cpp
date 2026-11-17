#include "app/WindowsUsersController.h"

#include <QVariantMap>

#include <algorithm>
#include <utility>

namespace devour::app {
namespace {

class UnavailableWindowsUsersRuntime final : public IWindowsUsersRuntime {
public:
    WindowsUsersRuntimeListResult listLocalUsers() override
    {
        return {.available = false, .administrator = false, .error = WindowsUsersRuntimeError::CapabilityUnavailable};
    }

    WindowsUsersRuntimeError applyAllowedUserChange(const QString&, bool) override
    { return WindowsUsersRuntimeError::CapabilityUnavailable; }

    void cancel() noexcept override { }
};

QString errorText(const WindowsUsersRuntimeError error)
{
    switch (error) {
    case WindowsUsersRuntimeError::None: return {};
    case WindowsUsersRuntimeError::CapabilityUnavailable:
        return QStringLiteral("Управление пользователями Windows недоступно на этой сборке.");
    case WindowsUsersRuntimeError::NotAdministrator:
        return QStringLiteral("Откройте приложение с правами администратора, чтобы изменить список пользователей.");
    case WindowsUsersRuntimeError::InvalidUser:
        return QStringLiteral("Выберите пользователя из доступного списка Windows. Ручной ввод SID не используется.");
    case WindowsUsersRuntimeError::NativeLocalUserRequired:
        return QStringLiteral("Windows не подтвердил индивидуальную учётную запись пользователя. Войдите под этой учётной записью и повторите.");
    case WindowsUsersRuntimeError::MachineBusy:
        return QStringLiteral("Сейчас активен другой владелец VPN. Передача без очистки запрещена: завершите текущий сеанс или повторите после безопасной очистки.");
    case WindowsUsersRuntimeError::Limit:
        return QStringLiteral("Достигнут лимит пользователей. Разрешено не более 32 активных пользователей и 256 известных записей.");
    case WindowsUsersRuntimeError::NativeFailure:
        return QStringLiteral("Не удалось обновить защищённые ACL или запись политики. Повторите операцию после проверки прав администратора.");
    case WindowsUsersRuntimeError::CommitMismatch:
        return QStringLiteral("Проверка записи не совпала с ожидаемой политикой. Повторите, чтобы завершить прерванное обновление.");
    case WindowsUsersRuntimeError::Cancelled:
        return QStringLiteral("Операция отменена. Изменения не применены.");
    }
    return QStringLiteral("Неизвестная ошибка управления пользователями Windows.");
}

} // namespace

WindowsUsersController::WindowsUsersController(std::shared_ptr<IWindowsUsersRuntime> runtime, QObject* parent)
    : QObject(parent), runtime_(std::move(runtime))
{
    if (!runtime_) runtime_ = std::make_shared<UnavailableWindowsUsersRuntime>();
}

QVariantList WindowsUsersController::users() const
{
    QVariantList values;
    const bool canMutate = capabilityAvailable_ && administrator_ && !busy_ && !pending_;
    for (const auto& row : rows_) {
        QVariantMap value;
        value.insert(QStringLiteral("sid"), row.sid);
        value.insert(QStringLiteral("displayName"), row.displayName);
        value.insert(QStringLiteral("allowed"), row.allowed);
        value.insert(QStringLiteral("canAllow"), canMutate && !row.allowed);
        value.insert(QStringLiteral("canRemove"), canMutate && row.allowed);
        values.push_back(value);
    }
    return values;
}

QString WindowsUsersController::pendingSid() const
{ return pending_ ? pending_->sid : QString{}; }

QString WindowsUsersController::pendingDisplayName() const
{ return pending_ ? pending_->displayName : QString{}; }

bool WindowsUsersController::pendingAllow() const noexcept
{ return pending_ && pending_->allow; }

QString WindowsUsersController::confirmationToken() const
{ return pending_ ? tokenFor(*pending_) : QString{}; }

std::optional<WindowsUserAccountRow> WindowsUsersController::findUser(const QString& sid) const
{
    const auto it = std::ranges::find(rows_, sid, &WindowsUserAccountRow::sid);
    if (it == rows_.end()) return std::nullopt;
    return *it;
}

bool WindowsUsersController::canMutateUser(const WindowsUserAccountRow& row, const bool allow) const noexcept
{ return capabilityAvailable_ && administrator_ && !busy_ && !pending_ && row.allowed != allow; }

QString WindowsUsersController::tokenFor(const PendingChange& pending) const
{
    return QStringLiteral("windows-users:%1:%2:%3")
        .arg(pending.token)
        .arg(pending.allow ? QStringLiteral("allow") : QStringLiteral("remove"))
        .arg(pending.sid);
}

void WindowsUsersController::setRows(WindowsUsersRuntimeListResult result)
{
    rows_ = std::move(result.users);
    std::ranges::sort(rows_, [](const auto& lhs, const auto& rhs) {
        const auto names = QString::localeAwareCompare(lhs.displayName, rhs.displayName);
        if (names != 0) return names < 0;
        return lhs.sid < rhs.sid;
    });
    capabilityAvailable_ = result.available && result.error != WindowsUsersRuntimeError::CapabilityUnavailable;
    administrator_ = result.administrator;
    if (!capabilityAvailable_ || !administrator_) clearPending();
    if (result.error == WindowsUsersRuntimeError::None) {
        message_ = administrator_
            ? QStringLiteral("Выберите пользователя Windows из доступного списка и подтвердите изменение. Ручной ввод SID отключён.")
            : QStringLiteral("Просмотр доступен, но изменение требует запуска от имени администратора.");
    } else {
        message_ = errorText(result.error);
    }
}

void WindowsUsersController::setError(const WindowsUsersRuntimeError error)
{ message_ = errorText(error); }

void WindowsUsersController::clearPending() noexcept
{ pending_.reset(); }

bool WindowsUsersController::reload()
{
    if (busy_ || !runtime_) return false;
    busy_ = true;
    emit changed();
    WindowsUsersRuntimeListResult result;
    try { result = runtime_->listLocalUsers(); }
    catch (...) { result = {.available = false, .administrator = false, .error = WindowsUsersRuntimeError::NativeFailure}; }
    setRows(std::move(result));
    busy_ = false;
    emit changed();
    return true;
}

bool WindowsUsersController::requestChange(const QString& sid, const bool allow)
{
    const auto row = findUser(sid);
    if (!row || !canMutateUser(*row, allow)) {
        if (!row) message_ = errorText(WindowsUsersRuntimeError::InvalidUser);
        emit changed();
        return false;
    }
    pending_ = PendingChange{.sid = row->sid, .displayName = row->displayName, .allow = allow, .token = tokenCounter_++};
    if (tokenCounter_ == 0U) tokenCounter_ = 1U;
    message_ = allow
        ? QStringLiteral("Подтвердите добавление локального пользователя. Приложение не принимает SID вручную.")
        : QStringLiteral("Подтвердите удаление доступа. Если этот пользователь владеет текущим VPN-сеансом, служба откажет без безопасной очистки.");
    emit changed();
    return true;
}

bool WindowsUsersController::confirm(const QString& expectedToken)
{
    if (busy_ || !pending_ || expectedToken.isEmpty() || expectedToken != tokenFor(*pending_) || !runtime_) return false;
    const auto pending = *pending_;
    busy_ = true;
    emit changed();
    WindowsUsersRuntimeError error = WindowsUsersRuntimeError::NativeFailure;
    try { error = runtime_->applyAllowedUserChange(pending.sid, pending.allow); }
    catch (...) { error = WindowsUsersRuntimeError::NativeFailure; }
    if (error == WindowsUsersRuntimeError::None) {
        clearPending();
        const QString success = pending.allow
            ? QStringLiteral("Пользователь добавлен. Обновите список, если Windows ещё не показал новую политику.")
            : QStringLiteral("Доступ пользователя удалён. Существующий сеанс не перехватывается автоматически.");
        try {
            setRows(runtime_->listLocalUsers());
            message_ = success;
        }
        catch (...) { message_ = QStringLiteral("Изменение принято, но список не удалось обновить. Повторите обновление."); }
    } else {
        setError(error);
    }
    busy_ = false;
    emit changed();
    return error == WindowsUsersRuntimeError::None;
}

bool WindowsUsersController::cancel()
{
    if (!pending_ && !busy_) return false;
    try { if (runtime_) runtime_->cancel(); } catch (...) { }
    clearPending();
    if (busy_) busy_ = false;
    message_ = errorText(WindowsUsersRuntimeError::Cancelled);
    emit changed();
    return true;
}

} // namespace devour::app


