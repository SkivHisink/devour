#include "cli/CommandParser.h"
#include "control/CommandCatalog.h"

#include <QCoreApplication>
#include <QJsonDocument>
#include <QSet>

#include <iostream>
#include <stdexcept>

namespace {
using namespace devour::cli;
using namespace devour::control;

void expect(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

QString example(const CommandParameter& parameter)
{
    switch (parameter.type) {
    case ParameterType::Identifier: return "fixture-id";
    case ParameterType::Text: return "fixture.example";
    case ParameterType::Boolean: return "true";
    case ParameterType::Integer: return "12";
    case ParameterType::Choice: return parameter.choices.front();
    case ParameterType::ProtectedPath: return "C:\\Fixture files\\output.txt";
    }
    throw std::runtime_error("unknown parameter type in frozen catalog");
}

QString option(QString name)
{
    return QStringLiteral("--") + name.replace('_', '-');
}

QStringList completeArguments(const CommandDescriptor& descriptor, bool slash)
{
    auto result = (slash ? descriptor.slashPath : descriptor.cliPath).split(' ');
    for (const auto& parameter : descriptor.parameters) {
        result.append(option(parameter.name));
        if (parameter.type != ParameterType::Boolean) result.append(example(parameter));
    }
    return result;
}

QString consoleLine(const QStringList& arguments)
{
    QStringList quoted;
    for (const auto& argument : arguments) {
        expect(!argument.contains('"'), "fixture needs quote escaping");
        quoted.append(argument.contains(' ') ? '"' + argument + '"' : argument);
    }
    return '/' + quoted.join(' ');
}

void allFrozenDescriptors()
{
    expect(commandCatalog().size() == 87, "frozen catalog descriptor count changed");
    QSet<QString> cliIds;
    QSet<QString> consoleIds;
    for (const auto& descriptor : commandCatalog()) {
        if (!descriptor.cliPath.isEmpty()) {
            const auto parsed = parseCommandLine(completeArguments(descriptor, false));
            if (!parsed.ok || parsed.commandId != descriptor.id)
                throw std::runtime_error((QStringLiteral("canonical CLI descriptor did not round trip: ")
                    + descriptor.id + '/' + parsed.errorCode).toStdString());
            expect(validateCommandParameters(descriptor, parsed.parameters), "CLI escaped frozen typed parameters");
            expect(parsed.secretSource == (descriptor.secretInput == SecretInputPolicy::PrivateInput
                ? SecretSource::Prompt : SecretSource::None), "CLI secret input policy changed");
            cliIds.insert(parsed.commandId);
        }
        const auto parsed = parseConsoleLine(consoleLine(completeArguments(descriptor, true)));
        if (!parsed.ok || parsed.commandId != descriptor.id)
            throw std::runtime_error((QStringLiteral("canonical slash descriptor did not round trip: ")
                + descriptor.id + '/' + parsed.errorCode).toStdString());
        expect(validateCommandParameters(descriptor, parsed.parameters), "console escaped frozen typed parameters");
        consoleIds.insert(parsed.commandId);
    }
    expect(cliIds.size() == 84 && consoleIds.size() == 87, "full CLI and console catalog coverage missing");
}

void requiredAndUnknownParameters()
{
    for (const auto& descriptor : commandCatalog()) {
        if (descriptor.cliPath.isEmpty()) continue;
        auto valid = completeArguments(descriptor, false);
        auto unknown = valid;
        unknown.append("--unknown-fixture-option");
        expect(!parseCommandLine(unknown).ok, "unknown parameter admitted for a descriptor");
        auto extra = valid;
        extra.append("unexpected-fixture-argument");
        // A cancel positional target plus --operation-id is the valid separate
        // retry-identity form; two positionals exceed either interpretation.
        if (descriptor.id == "operation.cancel") extra.append("another-unexpected-argument");
        expect(!parseCommandLine(extra).ok, "extra positional argument admitted");
        for (const auto& parameter : descriptor.parameters) {
            if (!parameter.required) continue;
            auto missing = valid;
            const auto index = missing.indexOf(option(parameter.name));
            expect(index >= 0, "required parameter fixture missing");
            missing.removeAt(index);
            if (parameter.type != ParameterType::Boolean) missing.removeAt(index);
            expect(!parseCommandLine(missing).ok, "required descriptor parameter became optional");
        }
    }
}

void independentGrammarExamples()
{
    const auto connect = parseCommandLine({"connect", "--entry", "de-1", "--exit=pl", "--protocol", "hysteria2", "--wait", "12"});
    expect(connect.ok && connect.commandId == "connect", "explicit connect grammar rejected");
    expect(connect.parameters == QJsonObject{{"entry_id", "de-1"}, {"exit_id", "pl"},
        {"protocol", "hysteria2"}, {"wait_seconds", 12}}, "connect alias or integer projection changed");
    expect(parseCommandLine({"connect"}).ok, "persistent connect without route overrides rejected");
    expect(parseCommandLine({"connect", "--wait=0"}).ok, "zero connect wait not accepted by frozen contract");
    expect(parseCommandLine({"account", "select", "fixture-account"}).parameters.value("account_id") == QJsonValue("fixture-account"), "positional account ID rejected");
    expect(parseCommandLine({"protection", "mode", "strict"}).parameters.value("mode") == QJsonValue("strict"), "positional choice rejected");
    expect(parseCommandLine({"protection", "pause", "30"}).parameters.value("seconds") == QJsonValue(30), "positional integer rejected");
    expect(parseCommandLine({"keys", "export", "fixture-key", "--output", "C:\\Fixture files\\private-output.txt", "--include-secrets", "--yes"}).confirmed,
        "explicit protected export grammar rejected");
    expect(parseCommandLine({"logs", "--follow"}).parameters.value("follow") == QJsonValue(true), "Boolean flag lost its type");
    expect(parseCommandLine({"logs", "--follow=false"}).parameters.value("follow") == QJsonValue(false), "explicit Boolean false lost its type");
    expect(parseCommandLine({"proxy", "env", "--shell=powershell"}).ok, "optional shell choice rejected");
    const auto operationStatus = parseCommandLine({"operation", "status", "--operation-id", "fixture-target"});
    expect(operationStatus.ok && operationStatus.parameters.value("operation_id") == QJsonValue("fixture-target")
        && operationStatus.operationId.isEmpty(), "named operation status target stolen by retry flag");
    const auto cancel = parseCommandLine({"cancel", "--operation-id", "fixture-target"});
    expect(cancel.ok && cancel.parameters.value("operation_id") == QJsonValue("fixture-target")
        && cancel.operationId.isEmpty(), "named cancel target stolen by retry flag");
    const auto cancelRetry = parseCommandLine({"cancel", "fixture-target", "--operation-id", "fixture-retry"});
    expect(cancelRetry.ok && cancelRetry.parameters.value("operation_id") == QJsonValue("fixture-target")
        && cancelRetry.operationId == "fixture-retry", "cancel target and retry identities conflated");
    const auto installer = parseCommandLine({"install-server", "--host", "fixture.example", "--port", "22", "--user", "fixture-user",
        "--host-key-fingerprint", "SHA256:fixture-fingerprint", "--stdin", "--yes"});
    expect(installer.ok && installer.commandId == "install-server" && installer.secretSource == SecretSource::StandardInput,
        "inert installer metadata grammar rejected");
}

void invalidGrammarAndTypes()
{
    const QList<QStringList> invalid{
        {"not-a-command"}, {"home"}, {"quit"}, {"theme", "dark"}, {"runtime"}, {"keys", "unknown"},
        {"connect", "pl"}, {"connect", "--entry", "de", "--entry-id", "nl"},
        {"connect", "--wait", "-1"}, {"connect", "--wait", "+1"}, {"connect", "--wait", " 1"},
        {"connect", "--wait", "1.5"}, {"connect", "--wait", "2147483648"}, {"connect", "--wait", "1e2"},
        {"connect", "--entry"}, {"connect", "--entry="}, {"connect", "--entry", "bad/id"},
        {"protection", "pause", "0"}, {"protection", "mode", "unsafe"}, {"language", "zz"},
        {"keys", "remove"}, {"keys", "export", "fixture-key", "--output", "output.txt"},
        {"keys", "export", "fixture-key", "--output", "output.txt", "--include-secrets=false"},
        {"logs", "--follow=1"}, {"logs", "--follow", "--follow"},
        {"status", "--watch=true"}, {"disconnect", "--watch"}, {"logs", "--watch"},
        {"status", "--operation-id", "fixture-operation"}, {"connect", "--operation-id", "invalid/id"},
        {"install-server", "--host", "fixture.example", "--user", "fixture", "--host-key-fingerprint", "SHA256:fixture", "--port", "65536"},
        {"install-server", "--host", "fixture.example", "--user", "fixture", "--host-key-fingerprint", "SHA256:fixture", "--port", "0"},
    };
    for (const auto& arguments : invalid) expect(!parseCommandLine(arguments).ok, "invalid grammar or type admitted");
    expect(!parseCommandLine({"keys", "show", QString(129, 'a')}).ok, "overlong identifier admitted");
    expect(!parseCommandLine({"split", "sites", "add", QString(17000, 'a')}).ok, "unbounded input admitted");
    expect(!parseCommandLine({QStringLiteral("status") + QChar(0x1b)}).ok, "terminal control admitted in argv");
}

void launchAndGlobalOptions()
{
    const auto bare = parseCommandLine({});
    expect(bare.ok && bare.bare && bare.commandId.isEmpty() && bare.mode == FrontendMode::Automatic, "bare TUI selection lost");
    const auto plain = parseCommandLine({"--plain"});
    expect(plain.ok && plain.bare && plain.mode == FrontendMode::Plain, "plain console selection lost");
    const auto status = parseCommandLine({"--json"});
    expect(status.ok && status.bare && status.json && status.commandId == "status", "bare JSON did not select read-only status");
    const auto watch = parseCommandLine({"--json", "--watch"});
    expect(watch.ok && watch.watch && watch.commandId == "status" && watch.parameters.value("watch").toBool(), "NDJSON watch grammar rejected");
    const auto global = parseCommandLine({"--lang", "ru", "--color=never", "--mouse", "off", "--ascii", "--non-interactive",
        "connect", "--timeout", "45", "--operation-id", "fixture-retry:1", "--json"});
    expect(global.ok && global.json && global.nonInteractive && global.ascii && global.language == "ru" &&
        global.color == "never" && global.mouse == "off" && global.timeoutSeconds == 45 && global.operationId == "fixture-retry:1",
        "global options failed before/after the command");
    for (const auto& language : {"ru", "en", "de", "fr", "hi", "zh", "es"})
        expect(parseCommandLine({"status", "--lang", QLatin1String(language)}).ok, "supported language rejected");
    const QList<QStringList> incompatible{
        {"--tui", "--plain"}, {"--plain", "--json"}, {"--tui", "--json"}, {"plain", "--json"},
        {"--tui", "--non-interactive"}, {"--plain", "status"}, {"--tui", "connect"},
        {"--json", "--json"}, {"--help", "--version"}, {"--timeout", "0"},
        {"--timeout", "86401"}, {"--timeout", "bad"}, {"--timeout"}, {"--lang", "zz"},
        {"--color", "rainbow"}, {"--mouse", "yes"}, {"--ascii=true"}, {"--json=false"},
    };
    for (const auto& arguments : incompatible) expect(!parseCommandLine(arguments).ok, "incompatible global options admitted");
}

void legacyHoldAndEmergencyGrammar()
{
    for (int seconds : {0, 1, 600}) {
        const auto parsed = parseCommandLine({"connect", "--hold", QString::number(seconds)});
        expect(parsed.ok && parsed.legacyHoldSeconds == seconds && !parsed.parameters.contains("hold"),
            "bounded diagnostic hold became unbounded or a daemon parameter");
    }
    const auto legacy = parseCommandLine({"--connect", "--hold", "2"});
    expect(legacy.ok && legacy.commandId == "connect" && legacy.legacyHoldSeconds == 2, "legacy spelling lost bounded adapter metadata");
    for (const auto& args : QList<QStringList>{{"connect","--hold","601"}, {"connect","--hold","-1"},
            {"status","--hold","1"}, {"disconnect","--hold","1"}, {"connect","--hold","+1"}})
        expect(!parseCommandLine(args).ok, "unsafe hold grammar admitted");
    const auto emergency = parseCommandLine({"disconnect", "--emergency"});
    expect(emergency.ok && emergency.parameters.value("emergency_owner_stop") == QJsonValue(true), "explicit emergency Stop marker lost");
    expect(!parseCommandLine({"connect", "--emergency"}).ok, "emergency authority applied to Start");
}

void localHelpAndVersion()
{
    for (const auto& arguments : QList<QStringList>{{"--help"}, {"-h"}, {"help"}, {"status", "--help"},
             {"keys", "remove", "--help"}, {"help", "runtime", "start"}}) {
        const auto parsed = parseCommandLine(arguments);
        expect(parsed.ok && parsed.help && parsed.commandId == "help" && parsed.secretSource == SecretSource::None,
            "help requires runtime or private input");
    }
    expect(parseCommandLine({"keys", "remove", "--help"}).parameters.value("command") == QJsonValue("keys.remove"), "command help lost stable ID");
    expect(parseCommandLine({"help", "runtime", "start"}).parameters.value("command") == QJsonValue("runtime.start"), "multiword help mapping failed");
    for (const auto& arguments : QList<QStringList>{{"version"}, {"--version"}, {"-V"}}) {
        const auto parsed = parseCommandLine(arguments);
        expect(parsed.ok && parsed.version && parsed.commandId == "version", "local version grammar failed");
    }
}

void safeSecretSourceSelectors()
{
    for (const auto& command : {QStringList{"activate"}, QStringList{"keys", "add"}, QStringList{"keys", "import"},
             QStringList{"local-networks", "join"}}) {
        expect(parseCommandLine(command).secretSource == SecretSource::Prompt, "private prompt is not the default source");
        auto fromStdin = command;
        fromStdin.append("--key-stdin");
        const auto stdinParsed = parseCommandLine(fromStdin);
        expect(stdinParsed.ok && stdinParsed.secretSource == SecretSource::StandardInput && stdinParsed.parameters.isEmpty(), "stdin selector became a wire parameter");
        auto fromFile = command;
        fromFile.append({"--secret-file", "C:\\Nonexistent fixture\\private-input.txt"});
        const auto fileParsed = parseCommandLine(fromFile);
        expect(fileParsed.ok && fileParsed.secretSource == SecretSource::ProtectedFile && !fileParsed.secretFile.isEmpty(), "protected-file selector failed");
    }
    const QList<QStringList> invalid{
        {"activate", "--key-stdin", "--stdin"}, {"activate", "--stdin", "--secret-file", "fixture.txt"},
        {"activate", "--secret-file"}, {"status", "--stdin"}, {"disconnect", "--secret-file", "fixture.txt"},
        {"--secret-file", "fixture.txt"}, {"activate", "--key-stdin=true"},
        {"activate", "--key", "SYNTHETIC_PRIVATE_VALUE"}, {"activate", "SYNTHETIC_PRIVATE_VALUE"},
        {"keys", "import", "--password", "SYNTHETIC_PRIVATE_VALUE"},
        {"keys", "add", "fixture://SYNTHETIC_PRIVATE_VALUE"},
        {"activate", "token=SYNTHETIC_PRIVATE_VALUE"},
        {"local-networks", "join", "invitation=SYNTHETIC_PRIVATE_VALUE"},
        {"activate", "-----BEGIN SYNTHETIC PRIVATE VALUE-----"},
        {"help", "--secret-file", "fixture.txt"},
    };
    for (const auto& arguments : invalid) {
        const auto parsed = parseCommandLine(arguments);
        expect(!parsed.ok && !parsed.errorCode.isEmpty() && !parsed.messageKey.isEmpty(), "unsafe secret input source admitted");
        expect(parsed.parameters.isEmpty() && parsed.commandId.isEmpty() && parsed.secretFile.isEmpty(), "rejected input retained parsed payload");
        expect(!(parsed.errorCode + parsed.messageKey).contains("SYNTHETIC"), "diagnostics reflected private input");
    }
}

void plainConsoleGrammarAndIsolation()
{
    expect(parseConsoleLine("/quit").commandId == "quit", "plain quit is not local detach");
    expect(parseConsoleLine("quit").commandId == "quit", "plain no-slash command rejected");
    expect(parseConsoleLine("/exit").commandId == "exits", "exit list confused with frontend quit");
    expect(parseConsoleLine("/exit pl").commandId == "exit.select", "exit selection confused with frontend quit");
    expect(parseConsoleLine("/entry de-1").parameters.value("entry_id") == QJsonValue("de-1"), "entry shorthand rejected");
    expect(parseConsoleLine("/protocol hysteria2").commandId == "protocol.select", "protocol shorthand rejected");
    expect(parseConsoleLine("/logs export \"C:\\Fixture files\\events.txt\"").parameters.value("output") == QJsonValue("C:\\Fixture files\\events.txt"), "quoted Windows path changed");
    expect(parseConsoleLine(QString::fromUtf8("/local-networks create 'Тестовая комната'")).parameters.value("label") == QJsonValue(QString::fromUtf8("Тестовая комната")), "Russian metadata quoting failed");
    for (const auto& line : {"", "/", "/sta", "/status | anything", "/status; /disconnect", "/status `anything`",
             "/status $(anything)", "/!anything", "/status\n/disconnect", "/status\r/disconnect", "/logs export 'unterminated",
             "/activate fixture://SYNTHETIC_PRIVATE_VALUE", "/keys import SYNTHETIC_PRIVATE_VALUE"})
        expect(!parseConsoleLine(QLatin1String(line)).ok, "unsafe or incomplete plain console command executed");
    expect(!parseConsoleLine(QStringLiteral("/status") + QChar(0x1b) + "[31m").ok, "terminal control admitted in console");
    expect(!parseConsoleLine(QString(4097, 'a')).ok, "plain console input is unbounded");
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    try {
        allFrozenDescriptors();
        requiredAndUnknownParameters();
        independentGrammarExamples();
        invalidGrammarAndTypes();
        launchAndGlobalOptions();
        legacyHoldAndEmergencyGrammar();
        localHelpAndVersion();
        safeSecretSourceSelectors();
        plainConsoleGrammarAndIsolation();
        std::cout << "PASS CliParserTests: 84 CLI / 87 console descriptors, typed grammar, globals, local help, private input isolation\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL CliParserTests: " << error.what() << '\n';
        return 1;
    }
}
