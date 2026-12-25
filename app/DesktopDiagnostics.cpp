#include "app/DesktopDiagnostics.h"

#include "app/ApplicationVersion.h"
#include "app/ClientBootstrapConfiguration.h"
#include "agent/LocalAgentContract.h"
#include "diagnostics/DiagnosticLog.h"

#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QSettings>
#include <QStandardPaths>

namespace devour::app {

namespace {

constexpr auto AgentLogErasePendingKey = "app/agentLogErasePending";

[[nodiscard]] diagnostics::Options clientLogOptions()
{
    const auto path = diagnosticsDirectoryPath();
#ifdef _WIN32
    const auto nativePath = path.toStdWString();
#else
    const auto nativePath = path.toStdString();
#endif
    return {.directory = nativePath, .role = diagnostics::Role::Client,
#ifdef _WIN32
        .maximumFileBytes = diagnostics::WindowsClientDiagnosticFileBytes,
        .decisionFileBytes = diagnostics::WindowsDecisionFileBytes,
#endif
    };
}

[[nodiscard]] bool startClientDiagnostics()
{
    const auto base = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    const bool started = !base.isEmpty() && QDir().mkpath(base) && diagnostics::start(clientLogOptions());
    if (!started) {
        // Never forward native errors, paths or arbitrary Qt messages to logs.
        qWarning("devour_diagnostics_unavailable");
        return false;
    }
    diagnostics::record(diagnostics::Event::ProcessStarted, {
        {diagnostics::Field::VersionMajor, version::Major},
        {diagnostics::Field::VersionMinor, version::Minor},
        {diagnostics::Field::VersionPatch, version::Patch},
        {diagnostics::Field::LocalAgentProtocol, agent::LocalAgentProtocolVersion},
        {diagnostics::Field::Configured, bootstrap::ClientLifecycleConfigured},
        {diagnostics::Field::ProductionRuntime,
            bootstrap::WindowsAllProtocolRuntimeConfigured ||
            bootstrap::LinuxAllProtocolRuntimeConfigured ||
            bootstrap::MobileAllProtocolRuntimeConfigured},
    });
    return true;
}

void stopClientDiagnostics()
{
    if (diagnostics::status().active) {
        diagnostics::record(diagnostics::Event::ProcessStopping);
    }
    diagnostics::stop();
}

} // namespace

QString diagnosticsDirectoryPath()
{
    const auto base = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    return base.isEmpty() ? QString{} : QDir(base).filePath(QStringLiteral("diagnostics"));
}

std::optional<bool> diagnosticsChoiceByUser()
{
    const auto value = QSettings().value(QString::fromLatin1(DiagnosticsEnabledKey));
    return value.isValid() ? std::optional<bool>{value.toBool()} : std::nullopt;
}

bool diagnosticsEnabledByUser()
{
    return diagnosticsChoiceByUser().value_or(true);
}

void setClientDiagnosticsRunning(const bool running)
{
    if (running == diagnostics::status().active) {
        return;
    }
    if (running) {
        (void)startClientDiagnostics();
    } else {
        stopClientDiagnostics();
    }
}

bool eraseClientDiagnostics()
{
    diagnostics::stop();
    const bool erased = diagnosticsDirectoryPath().isEmpty() || diagnostics::erase(clientLogOptions());
    setClientDiagnosticsRunning(diagnosticsEnabledByUser());
    return erased;
}

bool agentLogErasePending()
{
    return QSettings().value(QString::fromLatin1(AgentLogErasePendingKey)).toBool();
}

void setAgentLogErasePending(const bool pending)
{
    QSettings settings;
    if (pending) settings.setValue(QString::fromLatin1(AgentLogErasePendingKey), true);
    else settings.remove(QString::fromLatin1(AgentLogErasePendingKey));
    settings.sync();
}

DesktopDiagnostics::DesktopDiagnostics()
{
    if (diagnosticsEnabledByUser()) {
        (void)startClientDiagnostics();
    }
    // An orderly quit is marked before teardown: a disappearance after this
    // record points at teardown, one without it at a fatal or external kill.
    if (auto* const application = QCoreApplication::instance()) {
        QObject::connect(application, &QCoreApplication::aboutToQuit, [] {
            diagnostics::record(diagnostics::Event::ProcessStopping,
                {{diagnostics::Field::Operation, std::uint64_t{1}}});
        });
    }
}

DesktopDiagnostics::~DesktopDiagnostics()
{
    // Also covers a log the user switched on while the app was running.
    stopClientDiagnostics();
}

} // namespace devour::app
