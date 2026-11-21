#include "client/linux/InvokingUser.h"
#include "client_runtime/PlatformCompositionLinux.h"
#include "control/ControlProtocol.h"

#include <QCoreApplication>

#include <cstdio>
#include <string_view>

#if !defined(__linux__) || defined(__ANDROID__)
#error "The A16 daemon entry point is Linux desktop only"
#endif
#if defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB)
#error "The Linux client daemon must remain QtCore/Network only"
#endif

int main(int argc, char** argv)
{
    if (!devour::client::linux_desktop::adoptInvokingUser("devour-clientd")) {
        return 77;
    }
    QCoreApplication application(argc, argv);
    QCoreApplication::setApplicationName("devour-clientd");
    if (argc > 2 || (argc == 2 && std::string_view(argv[1]) != "--supervised" &&
                     std::string_view(argv[1]) != "--daemon")) {
        std::fputs("invalid_daemon_argument\n", stderr);
        return 1;
    }
    // No UID lock, socket, grant, agent, profile or store is touched in A16.
    // A17 must acquire the canonical native owner before any runtime factory.
    std::fputs(devour::client_runtime::linuxRuntimeUnsupportedMessage(), stderr);
    std::fputc('\n', stderr);
    return devour::control::controlErrorExitCode(devour::control::ControlError::UnsupportedCapability);
}
