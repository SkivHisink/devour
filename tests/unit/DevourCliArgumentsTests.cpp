// devour-cli translates terminal commands to the application's command mode.
#include "../../app/cli-launcher/DevourCliArguments.h"

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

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

    if (failures != 0) {
        return EXIT_FAILURE;
    }
    std::cout << "PASS devour-cli argument translation\n";
    return EXIT_SUCCESS;
}
