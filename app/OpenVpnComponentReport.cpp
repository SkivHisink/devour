#include "OpenVpnComponentReport.h"

#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QUrl>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <vector>
#endif

#include "OpenVpnAvailability.h"

namespace devour::app {

namespace {

constexpr qint64 MaximumResultBytes = 16 * 1024;
constexpr int MaximumReasonCharacters = 600;
// The elevated script's clock is this machine's clock, but its timestamp has
// whole seconds only.
constexpr qint64 StartToleranceSeconds = 5;

[[nodiscard]] QString devourDataDirectory()
{
    const QString programData = qEnvironmentVariable("ProgramData");
    return programData.isEmpty()
        ? QString{}
        : QDir::cleanPath(programData + QStringLiteral("/Devour"));
}

[[nodiscard]] QString machineOpenVpnExecutable()
{
    // The 64-bit Program Files, where the pinned OpenVPN MSI installs.
    QString programFiles = qEnvironmentVariable("ProgramW6432");
    if (programFiles.isEmpty()) {
        programFiles = qEnvironmentVariable("ProgramFiles");
    }
    return programFiles.isEmpty()
        ? QString{}
        : QDir::cleanPath(programFiles + QStringLiteral("/OpenVPN/bin/openvpn.exe"));
}

} // namespace

OpenVpnComponentReport::OpenVpnComponentReport(QObject* parent)
    : QObject(parent)
{
}

void OpenVpnComponentReport::markInstallStarted()
{
    installStartedUtc_ = QDateTime::currentDateTimeUtc();
}

QString OpenVpnComponentReport::lastFailureReason() const
{
    if (!installStartedUtc_.isValid()) {
        return {};
    }
    const QString directory = devourDataDirectory();
    if (directory.isEmpty()) {
        return {};
    }
    QFile file(directory + QStringLiteral("/install-result.json"));
    if (!file.open(QIODevice::ReadOnly) || file.size() > MaximumResultBytes) {
        return {};
    }
    const QJsonDocument document = QJsonDocument::fromJson(file.read(MaximumResultBytes));
    if (!document.isObject()) {
        return {};
    }
    const QJsonObject result = document.object();
    if (result.value(QStringLiteral("schema")).toString() !=
            QStringLiteral("devour.install-result.v1") ||
        result.value(QStringLiteral("result")).toString() != QStringLiteral("failed")) {
        return {};
    }
    const QDateTime finished = QDateTime::fromString(
        result.value(QStringLiteral("finishedUtc")).toString(), Qt::ISODate);
    if (!finished.isValid() ||
        finished < installStartedUtc_.addSecs(-StartToleranceSeconds)) {
        return {};
    }
    QString reason = result.value(QStringLiteral("message")).toString().simplified();
    if (reason.size() > MaximumReasonCharacters) {
        reason = reason.left(MaximumReasonCharacters) + QStringLiteral("...");
    }
    return reason;
}

QString OpenVpnComponentReport::installedOpenVpnVersion() const
{
#ifdef _WIN32
    const QString path = machineOpenVpnExecutable();
    if (path.isEmpty() || !QFileInfo(path).isFile()) {
        return {};
    }
    const std::wstring native = QDir::toNativeSeparators(path).toStdWString();
    DWORD ignored = 0;
    const DWORD size = GetFileVersionInfoSizeW(native.c_str(), &ignored);
    if (size == 0) {
        return {};
    }
    std::vector<unsigned char> data(size);
    if (!GetFileVersionInfoW(native.c_str(), 0, size, data.data())) {
        return {};
    }
    VS_FIXEDFILEINFO* info = nullptr;
    UINT length = 0;
    if (!VerQueryValueW(data.data(), L"\\", reinterpret_cast<void**>(&info), &length) ||
        info == nullptr || length < sizeof(VS_FIXEDFILEINFO) ||
        info->dwSignature != 0xFEEF04BDU) {
        return {};
    }
    return QStringLiteral("%1.%2.%3.%4")
        .arg(HIWORD(info->dwFileVersionMS))
        .arg(LOWORD(info->dwFileVersionMS))
        .arg(HIWORD(info->dwFileVersionLS))
        .arg(LOWORD(info->dwFileVersionLS));
#else
    return {};
#endif
}

QString OpenVpnComponentReport::unavailableReason() const
{
    return machineOpenVpnUnavailableReason();
}

bool OpenVpnComponentReport::differentOpenVpnInstalled() const
{
    const QString version = installedOpenVpnVersion();
    return !version.isEmpty() && !version.startsWith(QStringLiteral("2.7.5."));
}

bool OpenVpnComponentReport::openInstallLog() const
{
    const QString directory = devourDataDirectory();
    const QString log = directory + QStringLiteral("/install.log");
    if (directory.isEmpty() || !QFileInfo(log).isFile()) {
        return false;
    }
    return QDesktopServices::openUrl(QUrl::fromLocalFile(log));
}

} // namespace devour::app
