#include "app/GuiInstanceIdentity.h"

#include <QByteArray>
#include <QCryptographicHash>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#endif

namespace devour::app {
namespace {

#ifdef _WIN32
class ProcessToken final {
public:
    ProcessToken()
    {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &handle_)) handle_ = nullptr;
    }
    ~ProcessToken() { if (handle_ != nullptr) CloseHandle(handle_); }
    ProcessToken(const ProcessToken&) = delete;
    ProcessToken& operator=(const ProcessToken&) = delete;
    [[nodiscard]] HANDLE get() const noexcept { return handle_; }

private:
    HANDLE handle_{nullptr};
};

#endif

} // namespace

#ifdef _WIN32
std::optional<GuiInstanceIdentity> currentWindowsGuiIdentity()
{
    const ProcessToken token;
    if (token.get() == nullptr) return std::nullopt;

    // A user SID is bounded by SECURITY_MAX_SID_SIZE. Keep the native query
    // bounded as well; failure disables this optional GUI coordination.
    struct {
        TOKEN_USER user;
        BYTE sid[SECURITY_MAX_SID_SIZE];
    } userBuffer{};
    DWORD userBytes = 0U;
    if (!GetTokenInformation(token.get(), TokenUser, &userBuffer,
            static_cast<DWORD>(sizeof(userBuffer)), &userBytes) ||
        userBytes < sizeof(TOKEN_USER) || userBytes > sizeof(userBuffer) ||
        !IsValidSid(userBuffer.user.User.Sid)) {
        return std::nullopt;
    }

    DWORD sessionId = 0U;
    DWORD sessionBytes = 0U;
    if (!GetTokenInformation(token.get(), TokenSessionId, &sessionId,
            static_cast<DWORD>(sizeof(sessionId)), &sessionBytes) ||
        sessionBytes != sizeof(sessionId)) {
        return std::nullopt;
    }

    LPWSTR sidText = nullptr;
    if (!ConvertSidToStringSidW(userBuffer.user.User.Sid, &sidText)) {
        return std::nullopt;
    }
    const QString userSid = QString::fromWCharArray(sidText);
    LocalFree(sidText);
    return GuiInstanceIdentity{userSid, static_cast<quint32>(sessionId)};
}
#endif

QString guiInstanceServerName(const GuiInstanceIdentity& identity)
{
    if (identity.userSid.isEmpty()) return {};
    // Distinct fields and a new Windows namespace prevent both ambiguous
    // concatenation and handoff to a legacy endpoint shared across sessions.
    QByteArray scope = QByteArrayLiteral("Devour.GUI.Windows.v1");
    scope.append('\0');
    scope.append(identity.userSid.toUtf8());
    scope.append('\0');
    scope.append(QByteArray::number(identity.sessionId));
    return QStringLiteral("Devour.App.Windows.") + QString::fromLatin1(
        QCryptographicHash::hash(scope, QCryptographicHash::Sha256).toHex());
}

GuiInstanceScope guiInstanceScope(const GuiInstanceIdentityProbe& probe)
{
    if (!probe) return {};
    const auto identity = probe();
    return identity ? GuiInstanceScope{guiInstanceServerName(*identity)} : GuiInstanceScope{};
}

GuiInstanceScope currentGuiInstanceScope()
{
#ifdef _WIN32
    return guiInstanceScope(currentWindowsGuiIdentity);
#else
    QString user = qEnvironmentVariable("USERNAME");
    if (user.isEmpty()) user = qEnvironmentVariable("USER");
    const QByteArray digest = QCryptographicHash::hash(
        user.toUtf8(), QCryptographicHash::Sha256);
    return {QStringLiteral("Devour.App.") + QString::fromLatin1(digest.toHex().left(16))};
#endif
}

} // namespace devour::app
