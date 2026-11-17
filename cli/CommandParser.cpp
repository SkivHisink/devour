#include "cli/CommandParser.h"

#include "control/CommandCatalog.h"

#include <QSet>

namespace devour::cli {
namespace {
using namespace control;

constexpr qsizetype MaximumCommandLineCharacters = 16384;
constexpr qsizetype MaximumConsoleCharacters = 4096;

ParsedCommand failure(ParsedCommand result, const char* code)
{
    result.ok = false;
    // Error text never incorporates an argument, command line, path or payload.
    result.errorCode = QLatin1String(code);
    result.messageKey = QStringLiteral("cli.") + QLatin1String(code);
    result.parameters = {};
    result.commandId.clear();
    result.secretFile.clear();
    result.secretSource = SecretSource::None;
    return result;
}

bool containsControl(const QString& value)
{
    for (const auto c : value)
        if (c.unicode() < 0x20 || (c.unicode() >= 0x7f && c.unicode() <= 0x9f)) return true;
    return false;
}

bool looksSensitive(const QString& value)
{
    const auto folded = value.toCaseFolded();
    for (const auto* marker : {"://", "-----begin", "password=", "private_key=", "privatekey=",
             "token=", "access_key=", "accesskey=", "invitation=", "invite="})
        if (folded.contains(QLatin1String(marker))) return true;
    return false;
}

bool stableIdentifier(const QString& value)
{
    if (value.isEmpty() || value.size() > 128) return false;
    for (const auto c : value) {
        const auto u = c.unicode();
        if (!((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') ||
              (u >= '0' && u <= '9') || u == '-' || u == '_' || u == '.' || u == ':')) return false;
    }
    return true;
}

bool unsignedInteger(const QString& text, int minimum, int maximum, int* result)
{
    if (text.isEmpty()) return false;
    // Qt accepts leading spaces and '+'; the CLI contract accepts decimal digits.
    for (const auto c : text) if (c < QLatin1Char('0') || c > QLatin1Char('9')) return false;
    bool valid = false;
    const auto number = text.toLongLong(&valid);
    if (!valid || number < minimum || number > maximum) return false;
    *result = static_cast<int>(number);
    return true;
}

QString canonicalFlag(QString name)
{
    return name.replace('_', '-');
}

const CommandParameter* parameterForFlag(const CommandDescriptor& descriptor, const QString& name)
{
    for (const auto& parameter : descriptor.parameters) {
        if (canonicalFlag(parameter.name) == name || parameter.name == name) return &parameter;
        if ((parameter.name == "entry_id" && name == "entry") ||
            (parameter.name == "exit_id" && name == "exit") ||
            (parameter.name == "wait_seconds" && name == "wait") ||
            (parameter.name == "emergency_owner_stop" && name == "emergency")) return &parameter;
    }
    return nullptr;
}

bool secretValueOption(const QString& name)
{
    return QStringList{"key", "password", "secret", "token", "url", "config", "invitation",
        "invite", "access-key", "access_key", "private-key", "private_key", "credential",
        "credentials"}.contains(name);
}

struct Arguments {
    QStringList words;
    ParsedCommand options;
    bool secretSelector{false};
    const char* error{nullptr};
};

Arguments separateGlobals(const QStringList& arguments)
{
    Arguments result;
    QSet<QString> seen;
    qsizetype length = 0;
    for (qsizetype i = 0; i < arguments.size(); ++i) {
        const auto& argument = arguments[i];
        length += argument.size();
        if (length > MaximumCommandLineCharacters) { result.error = "input_too_long"; return result; }
        if (containsControl(argument)) { result.error = "invalid_input"; return result; }
        if (looksSensitive(argument)) { result.error = "use_private_input"; return result; }
        QString name;
        QString value;
        bool assigned = false;
        if (argument.startsWith("--")) {
            const auto equals = argument.indexOf('=');
            assigned = equals >= 0;
            name = argument.mid(2, assigned ? equals - 2 : -1);
            if (assigned) value = argument.mid(equals + 1);
        } else if (argument == "-h") name = "help";
        else if (argument == "-V") name = "version";
        const bool boolean = QStringList{"json", "plain", "tui", "help", "version", "watch",
            "yes", "non-interactive", "ascii", "key-stdin", "stdin", "connect"}.contains(name);
        const bool valued = QStringList{"secret-file", "timeout", "operation-id", "lang", "color", "mouse", "hold"}.contains(name);
        if (!boolean && !valued) {
            if (secretValueOption(name)) { result.error = "use_private_input"; return result; }
            result.words.append(argument);
            continue;
        }
        const auto identity = name == "key-stdin" ? QStringLiteral("stdin") : name;
        if (seen.contains(identity)) { result.error = "duplicate_option"; return result; }
        seen.insert(identity);
        if (boolean && assigned) { result.error = "invalid_option_value"; return result; }
        if (valued && !assigned) {
            if (++i >= arguments.size() || arguments[i].startsWith('-')) {
                result.error = "missing_option_value"; return result;
            }
            value = arguments[i];
            length += value.size();
            if (length > MaximumCommandLineCharacters) { result.error = "input_too_long"; return result; }
        }
        if (valued && (value.isEmpty() || containsControl(value))) { result.error = "invalid_option_value"; return result; }
        if (valued && looksSensitive(value)) { result.error = "use_private_input"; return result; }
        auto& options = result.options;
        if (name == "connect") result.words.append("connect");
        else if (name == "json") options.json = true;
        else if (name == "plain") {
            if (options.mode != FrontendMode::Automatic) { result.error = "incompatible_options"; return result; }
            options.mode = FrontendMode::Plain;
        } else if (name == "tui") {
            if (options.mode != FrontendMode::Automatic) { result.error = "incompatible_options"; return result; }
            options.mode = FrontendMode::Tui;
        } else if (name == "help") options.help = true;
        else if (name == "version") options.version = true;
        else if (name == "watch") options.watch = true;
        else if (name == "yes") options.confirmed = true;
        else if (name == "non-interactive") options.nonInteractive = true;
        else if (name == "ascii") options.ascii = true;
        else if (name == "key-stdin" || name == "stdin" || name == "secret-file") {
            if (result.secretSelector) { result.error = "incompatible_secret_sources"; return result; }
            result.secretSelector = true;
            options.secretSource = name == "secret-file" ? SecretSource::ProtectedFile : SecretSource::StandardInput;
            if (name == "secret-file") options.secretFile = value;
        } else if (name == "timeout") {
            if (!unsignedInteger(value, 1, 86400, &options.timeoutSeconds)) { result.error = "invalid_timeout"; return result; }
        } else if (name == "hold") {
            int seconds = 0;
            if (!unsignedInteger(value, 0, 600, &seconds)) { result.error = "invalid_hold"; return result; }
            options.legacyHoldSeconds = seconds;
        } else if (name == "operation-id") {
            if (!stableIdentifier(value)) { result.error = "invalid_operation_id"; return result; }
            options.operationId = value;
        } else if (name == "lang") {
            if (!QStringList{"ru", "en", "de", "fr", "hi", "zh", "es"}.contains(value)) { result.error = "invalid_language"; return result; }
            options.language = value;
        } else if (name == "color") {
            if (!QStringList{"auto", "always", "never"}.contains(value)) { result.error = "invalid_color"; return result; }
            options.color = value;
        } else if (name == "mouse") {
            if (!QStringList{"auto", "on", "off"}.contains(value)) { result.error = "invalid_mouse"; return result; }
            options.mouse = value;
        }
    }
    const auto& options = result.options;
    if ((options.help && options.version) || (options.json && options.mode != FrontendMode::Automatic) ||
        (options.nonInteractive && options.mode != FrontendMode::Automatic)) result.error = "incompatible_options";
    return result;
}

bool pathMatches(const QStringList& words, const QStringList& path)
{
    if (path.size() > words.size()) return false;
    for (qsizetype i = 0; i < path.size(); ++i) if (path[i] != words[i]) return false;
    return true;
}

const char* parseParameters(const CommandDescriptor& descriptor, const QStringList& words,
    qsizetype begin, QJsonObject* parameters)
{
    qsizetype positional = 0;
    for (qsizetype i = begin; i < words.size(); ++i) {
        const CommandParameter* parameter = nullptr;
        QString value;
        bool assigned = false;
        if (words[i].startsWith("--")) {
            const auto equals = words[i].indexOf('=');
            assigned = equals >= 0;
            const auto name = words[i].mid(2, assigned ? equals - 2 : -1);
            parameter = parameterForFlag(descriptor, name);
            if (!parameter) return secretValueOption(name) ? "use_private_input" : "unknown_option";
            if (parameters->contains(parameter->name)) return "duplicate_parameter";
            if (assigned) value = words[i].mid(equals + 1);
            if (parameter->type == ParameterType::Boolean) {
                if (assigned && value != "true" && value != "false") return "invalid_parameter";
                parameters->insert(parameter->name, !assigned || value == "true");
                continue;
            }
            if (!assigned) {
                if (++i >= words.size() || words[i].startsWith('-')) return "missing_option_value";
                value = words[i];
            }
        } else {
            if (words[i].startsWith('-')) return "unknown_option";
            if (descriptor.id == "connect") return "named_route_options_required";
            while (positional < descriptor.parameters.size() &&
                (descriptor.parameters[positional].type == ParameterType::Boolean ||
                    parameters->contains(descriptor.parameters[positional].name))) ++positional;
            if (positional >= descriptor.parameters.size())
                return descriptor.secretInput == SecretInputPolicy::PrivateInput ? "use_private_input" : "unexpected_argument";
            parameter = &descriptor.parameters[positional++];
            value = words[i];
        }
        if (value.isEmpty()) return "invalid_parameter";
        if (parameter->type == ParameterType::Integer) {
            int number = 0;
            if (!unsignedInteger(value, 0, 2147483647, &number)) return "invalid_parameter";
            parameters->insert(parameter->name, number);
        } else parameters->insert(parameter->name, value);
    }
    return validateCommandParameters(descriptor, *parameters) ? nullptr : "invalid_parameters";
}

ParsedCommand parse(const QStringList& arguments, bool console)
{
    auto separated = separateGlobals(arguments);
    auto result = separated.options;
    if (separated.error) return failure(result, separated.error);
    auto words = separated.words;
    result.bare = words.isEmpty();
    if (result.version) {
        if (!words.isEmpty() || separated.secretSelector || result.watch || !result.operationId.isEmpty() || result.legacyHoldSeconds)
            return failure(result, "incompatible_options");
        result.commandId = "version";
        result.ok = true;
        return result;
    }
    if (words.isEmpty() && (result.json || result.watch) && !result.help) words.append("status");
    if (words.isEmpty()) {
        if (separated.secretSelector || !result.operationId.isEmpty() || result.legacyHoldSeconds) return failure(result, "command_required");
        if (result.help) result.commandId = "help";
        // Terminal selection and the non-TTY bare usage response belong to main.
        result.ok = true;
        return result;
    }
    // Help for a multiword canonical command maps to its stable command ID.
    if (words.front() == "help" && words.size() > 2 && !words[1].startsWith('-')) {
        const auto requested = words.mid(1).join(' ');
        const CommandDescriptor* target = nullptr;
        for (const auto& descriptor : commandCatalog())
            if ((console ? descriptor.slashPath : descriptor.cliPath) == requested) { target = &descriptor; break; }
        if (!target) return failure(result, "unknown_command");
        words = {QStringLiteral("help"), target->id};
    }
    const CommandDescriptor* best = nullptr;
    QJsonObject bestParameters;
    bool bestUsesOperationArgument = false;
    qsizetype bestPathLength = -1;
    const char* parameterError = "unknown_command";
    qsizetype errorPathLength = -1;
    for (const auto& descriptor : commandCatalog()) {
        const auto grammar = console ? descriptor.slashPath : descriptor.cliPath;
        if (grammar.isEmpty()) continue;
        const auto path = grammar.split(' ');
        if (!pathMatches(words, path)) continue;
        QJsonObject parameters;
        bool usesOperationArgument = false;
        const auto* error = result.help ? nullptr : parseParameters(descriptor, words, path.size(), &parameters);
        // operation.status and cancel also have a required operation_id target.
        // Their named target spelling overlaps the optional mutation retry flag.
        // A positional target leaves --operation-id available as the retry ID;
        // without one the flag supplies the frozen descriptor's target field.
        if (error && QLatin1String(error) == QLatin1String("invalid_parameters")
            && !result.operationId.isEmpty() && !parameters.contains("operation_id")) {
            for (const auto& parameter : descriptor.parameters) {
                if (parameter.name != "operation_id") continue;
                parameters.insert("operation_id", result.operationId);
                if (validateCommandParameters(descriptor, parameters)) {
                    error = nullptr;
                    usesOperationArgument = true;
                }
                break;
            }
        }
        if (error) {
            if (path.size() > errorPathLength) { parameterError = error; errorPathLength = path.size(); }
            continue;
        }
        if (path.size() < bestPathLength) continue;
        if (path.size() == bestPathLength && best) return failure(result, "ambiguous_command");
        best = &descriptor;
        bestParameters = std::move(parameters);
        bestUsesOperationArgument = usesOperationArgument;
        bestPathLength = path.size();
    }
    if (!best) return failure(result, parameterError);
    if (bestUsesOperationArgument) result.operationId.clear();
    if (result.json && best->id == "plain" && !result.help) return failure(result, "incompatible_options");
    if (result.help) {
        result.commandId = "help";
        if (best->id != "help") result.parameters.insert("command", best->id);
    } else {
        result.commandId = best->id;
        result.parameters = std::move(bestParameters);
        result.help = best->id == "help";
        result.version = best->id == "version";
    }
    if (result.mode != FrontendMode::Automatic && best->effect != CommandEffect::LocalPresentation)
        return failure(result, "incompatible_options");
    if (result.watch) {
        if (best->id != "status" || result.help) return failure(result, "watch_requires_status");
        result.parameters.insert("watch", true);
    }
    if (!result.operationId.isEmpty() && (best->effect != CommandEffect::Mutation || result.help))
        return failure(result, "operation_id_requires_mutation");
    if (result.help || result.version) {
        if (separated.secretSelector) return failure(result, "secret_source_not_supported");
    } else if (best->secretInput == SecretInputPolicy::PrivateInput) {
        if (!separated.secretSelector) result.secretSource = SecretSource::Prompt;
    } else if (separated.secretSelector) return failure(result, "secret_source_not_supported");
    if (result.legacyHoldSeconds && (result.commandId != "connect" || result.help || result.watch))
        return failure(result, "hold_requires_connect");
    result.ok = true;
    return result;
}

} // namespace

ParsedCommand parseCommandLine(const QStringList& arguments)
{
    return parse(arguments, false);
}

ParsedCommand parseConsoleLine(const QString& line)
{
    if (line.size() > MaximumConsoleCharacters) return failure({}, "input_too_long");
    if (containsControl(line)) return failure({}, "invalid_input");
    if (looksSensitive(line)) return failure({}, "use_private_input");
    if (line.contains('|') || line.contains(';') || line.contains('`') || line.contains("$("))
        return failure({}, "shell_syntax_forbidden");
    auto source = line.trimmed();
    if (source.startsWith('/')) source.remove(0, 1);
    if (source.isEmpty()) return failure({}, "command_required");
    QStringList words;
    QString token;
    QChar quote;
    bool haveToken = false;
    for (const auto c : source) {
        if (quote.isNull() && c.isSpace()) {
            if (haveToken) { words.append(token); token.clear(); haveToken = false; }
        } else if (c == '\'' || c == '"') {
            if (quote.isNull()) quote = c;
            else if (quote == c) quote = {};
            else token += c;
            haveToken = true;
        } else { token += c; haveToken = true; }
    }
    if (!quote.isNull()) return failure({}, "invalid_quoting");
    if (haveToken) words.append(token);
    return parse(words, true);
}

} // namespace devour::cli
