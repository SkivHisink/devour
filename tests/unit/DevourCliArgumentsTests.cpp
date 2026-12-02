// devour-cli translates terminal commands to the application's command mode.
#include "../../app/cli-launcher/DevourCliArguments.h"

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#if defined(__linux__) && !defined(__ANDROID__)
#include "../../app/cli-launcher/LinuxHeldConnectionStop.h"

#include <cerrno>
#include <fcntl.h>
#include <sys/wait.h>
#endif

namespace {

using devour::cli_launcher::CliPlan;
using devour::cli_launcher::planCommand;
using Args = std::vector<std::string>;

int failures = 0;

void check(bool condition, const std::string& message)
{
    if (!condition) {
        std::cerr << "FAIL " << message << '\n';
        ++failures;
    }
}

void expectRun(const Args& input, const Args& expected, const std::string& name)
{
    const auto plan = planCommand(input);
    check(plan.kind == CliPlan::Kind::Run && plan.applicationArguments == expected, name);
}

void expectError(const Args& input, const std::string& name)
{
    const auto plan = planCommand(input);
    check(plan.kind == CliPlan::Kind::Error && plan.applicationArguments.empty() && !plan.error.empty(), name);
}

#if defined(__linux__) && !defined(__ANDROID__)
using devour::cli_launcher::LinuxHeldConnectionStop;
using devour::cli_launcher::LinuxHeldInputEnvironment;

int waitForProcess(const pid_t child)
{
    int status{};
    pid_t result;
    do {
        result = waitpid(child, &status, 0);
    } while (result < 0 && errno == EINTR);
    return result == child ? status : -1;
}

template<class Function>
bool isolated(const Function& test)
{
    const pid_t child = fork();
    if (child < 0) return false;
    if (child == 0) _exit(test() ? 0 : 1);
    const int status = waitForProcess(child);
    return status >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

void checkLinuxHeldConnectionStop()
{
    for (const int signal : devour::cli_launcher::LinuxHeldStopSignals) {
        check(isolated([signal] {
            unsetenv(LinuxHeldInputEnvironment);
            sigset_t blocked;
            sigemptyset(&blocked);
            sigaddset(&blocked, signal);
            if (sigprocmask(SIG_BLOCK, &blocked, nullptr) != 0 || raise(signal) != 0) return false;
            LinuxHeldConnectionStop stop;
            return stop.arm() && stop.requested() && raise(signal) == 0 && stop.requested();
        }), "stop signal queued before exec and repeated during cleanup: " + std::to_string(signal));
    }
    check(isolated([] {
        int channel[2];
        if (pipe2(channel, O_CLOEXEC) != 0 || dup2(channel[0], STDIN_FILENO) < 0 ||
            setenv(LinuxHeldInputEnvironment, "1", 1) != 0) return false;
        if (channel[0] != STDIN_FILENO) close(channel[0]);
        const pid_t writer = fork();
        if (writer < 0) return false;
        if (writer == 0) {
            for (;;) pause();
        }
        const bool wrote = write(channel[1], "x", 1) == 1;
        close(channel[1]);
        LinuxHeldConnectionStop stop;
        const bool held = stop.arm() && !stop.requested();
        if (kill(writer, SIGKILL) != 0) return false;
        const int status = waitForProcess(writer);
        return wrote && held && status >= 0 && WIFSIGNALED(status) && stop.requested();
    }), "launcher death closes its lifetime writer even when unread pipe data remains");
    check(isolated([] {
        int channel[2];
        if (pipe2(channel, O_CLOEXEC) != 0 || dup2(channel[0], STDIN_FILENO) < 0) return false;
        if (channel[0] != STDIN_FILENO) close(channel[0]);
        close(channel[1]);
        unsetenv(LinuxHeldInputEnvironment);
        LinuxHeldConnectionStop stop;
        if (!stop.arm() || stop.requested()) return false;
        if (pipe2(channel, O_CLOEXEC) != 0) return false;
        close(channel[0]);
        const bool ignored = write(channel[1], "x", 1) < 0 && errno == EPIPE;
        close(channel[1]);
        return ignored && !stop.requested();
    }), "direct Devour ignores unrelated stdin EOF and survives a closed output pipe");
}
#endif

} // namespace

int main()
{
    check(planCommand({}).kind == CliPlan::Kind::Help, "no arguments shows help");
    check(planCommand({"help"}).kind == CliPlan::Kind::Help, "help");
    check(planCommand({"--help"}).kind == CliPlan::Kind::Help, "--help");
    check(planCommand({"version"}).kind == CliPlan::Kind::Version, "version");

    expectRun({"status"}, {"--status"}, "status");
    expectRun({"disconnect"}, {"--disconnect"}, "disconnect");
    expectRun({"exits"}, {"--exits"}, "exits");
    expectRun({"protocols"}, {"--protocols"}, "protocols");
    expectRun({"recover"}, {"--recover"}, "recover");
    expectRun({"diagnostics"}, {"--diagnostics"}, "diagnostics");
    expectRun({"exit", "pl"}, {"--select-exit", "pl"}, "exit <code>");
    expectRun({"select-exit", "dk"}, {"--select-exit", "dk"}, "select-exit <code>");
    expectError({"status", "extra"}, "simple command with an argument");
    expectError({"exit"}, "exit without a code");
    expectError({"exit", "--pl"}, "exit with a flag as code");
    expectError({"frobnicate"}, "unknown command");

    // connect stays until stopped unless a finite hold is asked for.
    const auto connect = planCommand({"connect"});
    check(connect.kind == CliPlan::Kind::Run && connect.keepsStdinOpen &&
            connect.applicationArguments == Args{"--connect", "--until-stopped"},
        "connect holds until stopped");
    expectRun({"connect", "pl"}, {"--connect", "--exit", "pl", "--until-stopped"}, "connect <exit>");
    expectRun({"connect", "--exit", "pl", "--protocol", "wireguard", "--timeout", "45"},
        {"--connect", "--exit", "pl", "--protocol", "wireguard", "--connect-timeout", "45", "--until-stopped"},
        "connect with options");
    const auto held = planCommand({"connect", "--hold", "30"});
    check(held.kind == CliPlan::Kind::Run && !held.keepsStdinOpen &&
            held.applicationArguments == Args{"--connect", "--hold", "30"},
        "connect --hold is finite and closes stdin");
    expectError({"connect", "pl", "dk"}, "two exits");
    expectError({"connect", "pl", "--exit", "dk"}, "positional and --exit");
    expectError({"connect", "--protocol"}, "--protocol without value");
    expectError({"connect", "--bogus"}, "unknown connect option");

    // The access key never becomes an application argument.
    const auto activate = planCommand({"activate"});
    check(activate.kind == CliPlan::Kind::Run && activate.readsAccessKey && activate.inlineAccessKey.empty() &&
            activate.applicationArguments == Args{"--activate", "-"},
        "activate prompts");
    const auto inlineKey = planCommand({"activate", "SECRETKEY"});
    check(inlineKey.readsAccessKey && inlineKey.inlineAccessKey == "SECRETKEY" &&
            inlineKey.applicationArguments == Args{"--activate", "-"},
        "activate <key> still sends the key on stdin");
    expectError({"activate", "a", "b"}, "activate with two keys");

    // The application's own flags pass through for scripts.
    expectRun({"--status"}, {"--status"}, "pass-through flag");
    const auto passConnect = planCommand({"--connect", "--until-stopped"});
    check(passConnect.keepsStdinOpen, "pass-through --until-stopped keeps stdin open");
    const auto passActivate = planCommand({"--activate", "-"});
    check(passActivate.readsAccessKey, "pass-through --activate - reads the key");

#if defined(__linux__) && !defined(__ANDROID__)
    checkLinuxHeldConnectionStop();
#endif

    if (failures != 0) {
        return EXIT_FAILURE;
    }
    std::cout << "PASS devour-cli argument translation\n";
    return EXIT_SUCCESS;
}
