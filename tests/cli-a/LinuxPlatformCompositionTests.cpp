#include "client_runtime/PlatformCompositionLinux.h"
#include "client_runtime/RuntimeAdmission.h"
#include "cli/ControlClient.h"
#include "cli/JsonOutput.h"

#include <QCoreApplication>
#if defined(__linux__) && !defined(__ANDROID__)
#include <QDir>
#include <QProcess>
#endif

#include <array>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string_view>

#if defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB)
#error "The Linux platform contract must remain headless"
#endif

namespace {
void expect(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}
}

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    using namespace devour::client_runtime;
    try {
        const std::array features{LinuxRuntimeFeature::UidOwner, LinuxRuntimeFeature::ControlSocket,
            LinuxRuntimeFeature::SessionGrant, LinuxRuntimeFeature::AgentDispatch};
        const std::array<std::string_view, 4> refusals{"linux_uid_owner_unsupported_until_a17",
            "linux_control_socket_unsupported_until_a17", "linux_session_grants_unsupported_until_a17",
            "linux_agent_dispatch_unsupported_until_a17"};
        for (std::size_t index = 0; index < features.size(); ++index) {
            const auto capability = linuxRuntimeCapability(features[index]);
            expect(!capability.supported, "A16 must not advertise A17 capabilities");
            expect(capability.refusal == refusals[index], "Every A17 feature needs its exact explicit refusal");
        }
        expect(!linuxRuntimeCapability(static_cast<LinuxRuntimeFeature>(-1)).supported,
            "Unknown platform capability must fail closed");
        expect(std::string_view(linuxRuntimeUnsupportedMessage()).find("unsupported until A17") != std::string_view::npos,
            "Native refusal must explain the A17 boundary");

        LinuxRuntimeOwnerLeaseProvider provider;
        unsigned factories{};
        for (int attempt = 0; attempt < 3; ++attempt) {
            auto acquired = provider.acquire();
            expect(acquired.status == RuntimeOwnerStatus::Unavailable && !acquired.lease,
                "Linux cannot acquire owner authority before A17");
            const auto created = RuntimeFactoryHost::create(provider, [&](const RuntimeMutationTicket&) {
                ++factories;
                return std::make_unique<RuntimeComposition>();
            });
            expect(created.status == RuntimeOwnerStatus::Unavailable && !created.host,
                "Unavailable native owner must refuse runtime creation");
        }
        expect(factories == 0U, "A16 owner refusal must precede every runtime factory");

#if defined(__linux__) && !defined(__ANDROID__)
        QProcess daemon;
        daemon.setProgram(QDir(QCoreApplication::applicationDirPath()).filePath("devour-clientd"));
        daemon.setArguments({"--daemon"});
        daemon.setProcessChannelMode(QProcess::SeparateChannels);
        daemon.start();
        const bool started = daemon.waitForStarted(5000);
        const bool finished = started && daemon.waitForFinished(5000);
        if (!finished && daemon.state() != QProcess::NotRunning) {
            // Only this QProcess-owned refusal child is terminated on timeout.
            daemon.kill();
            (void)daemon.waitForFinished(1000);
        }
        expect(started, "Linux daemon refusal process must start");
        expect(finished, "Linux daemon must refuse within the bounded wait");
        expect(daemon.exitStatus() == QProcess::NormalExit && daemon.exitCode() == 7,
            "Linux daemon must exit normally with unsupported capability code 7");
        expect(daemon.readAllStandardOutput().isEmpty(), "Linux daemon refusal must not write stdout");
        expect(daemon.readAllStandardError() == QByteArray(
            "unsupported until A17: Linux UID owner, control socket, session grants and agent dispatch\n"),
            "Linux daemon must emit the exact explicit A17 refusal");

        const auto native = devour::cli::nativeControlClientOptions();
        expect(native.channelUnavailableError == devour::control::ControlError::UnsupportedCapability,
            "Linux native transport must refuse as unsupported, never as missing Windows pipe");
        devour::cli::ControlClient client(native);
        const auto status = client.execute("status");
        expect(status.value("error_code") == QJsonValue("unsupported_capability") &&
            status.value("request_id") == QJsonValue("linux-unsupported-until-A17") &&
            devour::cli::outputExitCode(status) == 7,
            "Linux status must return an explicit canonical A17 refusal");
        expect(devour::cli::canonicalOutput(status) == status,
            "Native refusal must preserve the canonical output schema");
        const auto connect = client.execute("connect");
        expect(connect.value("error_code") == QJsonValue("unsupported_capability") &&
            connect.contains("operation_id") && devour::cli::outputExitCode(connect) == 7,
            "Linux mutation must refuse before discovery, with its operation identity");
#endif
        std::cout << "Linux A16 platform composition: A17 refusals, no owner, no factories, canonical output\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
