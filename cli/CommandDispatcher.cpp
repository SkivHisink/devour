#include "cli/CommandDispatcher.h"
#include "cli/JsonOutput.h"
#include "cli/ExportOutput.h"
#include "cli/SecretInput.h"
#include "cli/PlainConsole.h"
#ifndef DEVOUR_CLI_VERSION
#define DEVOUR_CLI_VERSION "unknown"
#endif
#include "control/CommandCatalog.h"

namespace devour::cli {
using namespace control;
QString commandHelp(const QString& selected, bool console)
{
    QString text = QStringLiteral("Devour CLI / A5 daemon protocol\n"
        "Usage: devour [COMMAND] [OPTIONS]\n"
        "Bare interactive devour opens the product TUI; --plain selects line mode.\n"
        "Bare redirected invocation prints help and exits 2. --json alone reads status.\n"
        "Global: --json --help --version --non-interactive --timeout SECONDS\n"
        "Console: --tui --plain --color auto|always|never --ascii --mouse auto|on|off --lang CODE\n"
        "Mutations: --yes (required for confirmation commands), --operation-id ID (retry identity)\n"
        "Private input: echo-off terminal prompt, --key-stdin / --stdin, --secret-file PATH.\n"
        "Never put a key, password or connection URL in arguments. No history/transcript is saved.\n"
        "Existing daemon only: protected public receipt discovery; no endpoint or trust overrides.\n"
        "Explicit safety Stop: disconnect --emergency; skips status and uses the existing owner.\n"
        "Legacy diagnostic: --connect --hold SECONDS (0..600); captured-operation cleanup only.\n"
        "status --watch emits fresh snapshot envelopes as NDJSON until --timeout or detach.\n"
        "connect persists runtime intent after this frontend exits. Only disconnect stops intent;\n"
        "protection release separately releases an owned guard. Timeout is outcome unknown;\n"
        "query operation status ID and reuse --operation-id when retrying a mutation.\n\n");
    for (const auto& descriptor : commandCatalog()) {
        const auto path = console ? descriptor.slashPath : descriptor.cliPath;
        if (path.isEmpty() || (!selected.isEmpty() && descriptor.id != selected)) continue;
        text += (console ? QStringLiteral("/") : QString{}) + path;
        for (const auto& parameter : descriptor.parameters) {
            QString name = parameter.name;
            name.replace('_', '-');
            const QString value = parameter.type == ParameterType::Boolean ? QString{} : QStringLiteral(" VALUE");
            text += parameter.required ? " --" + name + value : " [--" + name + value + ']';
            if (parameter.type == ParameterType::Choice) text += " {" + parameter.choices.join('|') + '}';
        }
        if (descriptor.secretInput == SecretInputPolicy::PrivateInput) text += " [--stdin | --secret-file PATH]";
        if (descriptor.confirmationRequired) text += " --yes";
        text += '\n';
    }
    text += QStringLiteral("\nExit codes: 0 success, 1 internal, 2 usage/input, 3 timeout/unknown, 4 authorization/store,\n"
        "5 activation/profile, 6 owner/busy, 7 unsupported, 8 operational, 9 policy, 10 absent, 11 provisioning.\n");
    return text;
}
CommandDispatcher::CommandDispatcher(ControlClientOptions options) : client_(std::move(options)) {}
QJsonObject CommandDispatcher::dispatch(const ParsedCommand& command)
{
    auto fail = [](ControlError error) { return errorEnvelope("cli-dispatch", error); };
    if (!command.accepted()) return fail(ControlError::InvalidRequest);
    if (command.commandId == "help") return localEnvelope("help", {{"text", commandHelp(command.parameters.value("command").toString())}});
    if (command.commandId == "version") return localEnvelope("version", {{"version", DEVOUR_CLI_VERSION}, {"protocol_schema", ControlSchemaVersion}});
    const auto* descriptor = findCommand(command.commandId);
    if (!descriptor || !validateCommandParameters(*descriptor, command.parameters)) return fail(ControlError::InvalidRequest);
    if (descriptor->effect == CommandEffect::LocalPresentation) return fail(ControlError::UnsupportedCommand);

    if (descriptor->confirmationRequired && !command.confirmed) return fail(ControlError::PolicyDenied);
    SensitiveInput input;
    const bool joinKnownNetwork = command.commandId == "local-networks.join"
        && command.parameters.contains("network_id") && command.secretSource == SecretSource::Prompt;
    if (descriptor->secretInput == SecretInputPolicy::PrivateInput && !joinKnownNetwork) {
        if (command.secretSource == SecretSource::Prompt && (command.nonInteractive || !terminalInputAvailable()))
            return fail(ControlError::InvalidRequest);
        SecretInputOptions options;
        options.source = command.secretSource == SecretSource::StandardInput ? SecretInputSource::Stdin
            : command.secretSource == SecretSource::ProtectedFile ? SecretInputSource::ProtectedFile : SecretInputSource::Prompt;
        options.path = command.secretFile;
        auto result = readSecretInput(options);
        if (!result.ok()) return fail(result.error);
        input = std::move(result.input);
    }
    // The owner executes the frozen command and returns its typed workflow
    // result. Confirmed commands review and consume an exact one-use owner
    // grant on the same channel; frontend --yes alone supplies no authority.
    if (command.legacyHoldSeconds) {
        if (command.commandId != "connect" || *command.legacyHoldSeconds < 0 || *command.legacyHoldSeconds > 600)
            return fail(ControlError::InvalidRequest);
        return canonicalOutput(runLegacyDiagnosticHold(client_, command.parameters, *command.legacyHoldSeconds, {}, command.operationId, command.expectedRevision));
    }
    auto response=canonicalOutput(client_.execute(command.commandId, command.parameters, std::move(input), command.operationId,
        command.expectedRevision, command.confirmed));
    if(command.commandId=="diagnostics.export")response=client_.awaitExportArtifact(response);
    return canonicalOutput(materializeSanitizedExport(command.commandId,command.parameters,response));
}
QJsonObject CommandDispatcher::watchSnapshot() { return canonicalOutput(client_.nextWatchSnapshot()); }
QJsonObject CommandDispatcher::logPage() { return canonicalOutput(client_.nextLogPage()); }
}
