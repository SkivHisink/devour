#pragma once

// devour-cli: the terminal front end of the installed Devour application.
// It owns no VPN state. Each command is translated to the application's own
// command mode (Devour --status, --connect, ...), which the privileged agent
// already trusts and which the release tests exercise. This header is the pure,
// host-testable translation; DevourCliMain.cpp only runs the result.

#include <string>
#include <string_view>
#include <vector>

namespace devour::cli_launcher {

struct CliPlan {
    enum class Kind { Run, Help, Version, Error };
    Kind kind{Kind::Help};
    std::vector<std::string> applicationArguments; // without argv[0]
    // The access key is never put on a command line: the launcher prompts for
    // it (or reads stdin) and feeds it to `Devour --activate -` on stdin.
    bool readsAccessKey{};
    // `connect` stays connected until stopped. The launcher keeps the
    // application's stdin pipe open and closes it to request a clean disconnect.
    bool keepsStdinOpen{};
    std::string inlineAccessKey; // `activate <key>` for scripts; still sent via stdin
    std::string error;
};

inline constexpr std::string_view HelpText =
    "Usage: devour-cli <command> [options]\n"
    "\n"
    "Commands:\n"
    "  status                         show the connection and account state\n"
    "  connect [<exit>] [options]     connect and stay connected until Ctrl+C\n"
    "      --exit <code>              exit location code (see `devour-cli exits`)\n"
    "      --protocol <code>          use only this protocol (see `devour-cli protocols`)\n"
    "      --timeout <seconds>        give up connecting after 1..120 seconds\n"
    "      --hold <seconds>           disconnect by itself after 0..3600 seconds\n"
    "  disconnect                     disconnect (Windows: also from another terminal)\n"
    "  exits                          list exit locations\n"
    "  exit <code>                    choose the exit location for next connections\n"
    "  protocols                      list the protocols offered to this device\n"
    "  mcp                            serve MCP over stdin/stdout for the running window\n"
    "  activate                       activate this device with an access key\n"
    "                                 (asked for without echo, or read from stdin)\n"
    "  recover                        repair a device that needs recovery\n"
    "  diagnostics                    write a diagnostics report\n"
    "  version                        show the devour-cli version\n"
    "  help                           show this help\n"
    "\n"
    "Keep Devour open for MCP and enable an installed MCP mod in Settings > Mods.\n"
    "Close the Devour window before running VPN commands from the terminal.\n"
    "On Linux, `sudo devour-cli ...` acts for the user who ran sudo.\n";

[[nodiscard]] inline bool isPassThroughFlag(std::string_view argument)
{
    return argument.size() > 2U && argument.substr(0, 2) == "--";
}

[[nodiscard]] inline CliPlan planCommand(const std::vector<std::string>& arguments)
{
    CliPlan plan;
    if (arguments.empty()) {
        return plan; // Help
    }
    const std::string& command = arguments.front();
    const auto rest = std::vector<std::string>(arguments.begin() + 1, arguments.end());
    const auto fail = [&plan](std::string message) {
        plan.kind = CliPlan::Kind::Error;
        plan.applicationArguments.clear();
        plan.error = std::move(message);
        return plan;
    };
    const auto simple = [&](const char* flag) {
        if (!rest.empty()) {
            return fail("`" + command + "` takes no arguments");
        }
        plan.kind = CliPlan::Kind::Run;
        plan.applicationArguments = {flag};
        return plan;
    };

    if (command == "help" || command == "-h" || command == "--help") {
        return plan;
    }
    if (command == "version" || command == "--version") {
        plan.kind = CliPlan::Kind::Version;
        return plan;
    }
    if (command == "status") return simple("--status");
    if (command == "disconnect") return simple("--disconnect");
    if (command == "exits") return simple("--exits");
    if (command == "mcp") return simple("--mcp");
    if (command == "protocols") return simple("--protocols");
    if (command == "recover") return simple("--recover");
    if (command == "diagnostics") return simple("--diagnostics");
    if (command == "exit" || command == "select-exit") {
        if (rest.size() != 1U || rest.front().empty() || rest.front().front() == '-') {
            return fail("`" + command + "` needs one exit code, e.g. `devour-cli exit pl`");
        }
        plan.kind = CliPlan::Kind::Run;
        plan.applicationArguments = {"--select-exit", rest.front()};
        return plan;
    }
    if (command == "activate") {
        if (rest.size() > 1U) {
            return fail("`activate` takes at most one access key");
        }
        plan.kind = CliPlan::Kind::Run;
        plan.applicationArguments = {"--activate", "-"};
        plan.readsAccessKey = true;
        if (!rest.empty()) {
            plan.inlineAccessKey = rest.front();
        }
        return plan;
    }
    if (command == "connect") {
        plan.kind = CliPlan::Kind::Run;
        plan.applicationArguments = {"--connect"};
        bool exitGiven = false;
        bool holdGiven = false;
        for (std::size_t index = 0; index < rest.size(); ++index) {
            const std::string& option = rest[index];
            const bool hasValue = index + 1U < rest.size();
            if (option == "--exit" || option == "--protocol" || option == "--timeout" || option == "--hold") {
                if (!hasValue) {
                    return fail("`" + option + "` needs a value");
                }
                if (option == "--exit") {
                    if (exitGiven) return fail("only one exit can be given");
                    exitGiven = true;
                }
                holdGiven = holdGiven || option == "--hold";
                plan.applicationArguments.push_back(option == "--timeout" ? "--connect-timeout" : option);
                plan.applicationArguments.push_back(rest[++index]);
                continue;
            }
            if (!option.empty() && option.front() != '-' && !exitGiven) {
                exitGiven = true;
                plan.applicationArguments.push_back("--exit");
                plan.applicationArguments.push_back(option);
                continue;
            }
            return fail("unknown option for `connect`: " + option);
        }
        if (!holdGiven) {
            plan.applicationArguments.push_back("--until-stopped");
            plan.keepsStdinOpen = true;
        }
        return plan;
    }
    // Power users and scripts may still speak the application's own flags.
    if (isPassThroughFlag(command)) {
        plan.kind = CliPlan::Kind::Run;
        plan.applicationArguments = arguments;
        for (std::size_t index = 0; index < arguments.size(); ++index) {
            if (arguments[index] == "--activate" && index + 1U < arguments.size() && arguments[index + 1U] == "-") {
                plan.readsAccessKey = true;
            }
            if (arguments[index] == "--until-stopped") {
                plan.keepsStdinOpen = true;
            }
        }
        return plan;
    }
    return fail("unknown command `" + command + "`; see `devour-cli help`");
}

} // namespace devour::cli_launcher
