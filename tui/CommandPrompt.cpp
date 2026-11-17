#include "tui/CommandPrompt.h"

#include <QRegularExpression>
#include <QSet>

namespace devour::tui {
using namespace control;
bool CommandPrompt::looksSensitive(const QString& input)
{
    const QString folded = input.toCaseFolded();
    for (const char* marker : {"://", "-----begin", "password=", "private_key=", "privatekey=", "token=", "access_key=", "accesskey=", "invite="})
        if (folded.contains(QLatin1String(marker))) return true;
    // Long opaque payloads have no place in this metadata-only grammar.
    static const QRegularExpression opaque(R"((?:^|\s)[A-Za-z0-9+/_=-]{40,}(?:\s|$))");
    return opaque.match(input).hasMatch();
}

QStringList CommandPrompt::tokens(const QString& input, bool* valid)
{
    if (valid) *valid = false;
    QStringList result;
    QString token;
    QChar quote;
    bool haveToken = false;
    for (QChar ch : input) {
        if (ch.unicode() < 0x20 || (ch.unicode() >= 0x7f && ch.unicode() <= 0x9f)) return {};
        if (quote.isNull() && ch.isSpace()) {
            if (haveToken) { result.append(token); token.clear(); haveToken = false; }
        } else if (ch == '\'' || ch == '"') {
            if (quote.isNull()) quote = ch;
            else if (quote == ch) quote = {};
            else token += ch;
            haveToken = true;
        } else { token += ch; haveToken = true; }
    }
    if (!quote.isNull()) return {};
    if (haveToken) result.append(token);
    if (valid) *valid = true;
    return result;
}

ParsedCommand CommandPrompt::parse(const QString& input)
{
    ParsedCommand result;
    if (input.contains('\n') || input.contains('\r')) {
        result.status = PromptStatus::ReviewRequired;
        result.errorCode = "multiline_review_required";
        return result;
    }
    if (looksSensitive(input)) { result.errorCode = "use_private_input"; return result; }
    result.canonical = cli::parseConsoleLine(input);
    if (!result.canonical.accepted()) { result.errorCode = result.canonical.errorCode; return result; }
    const auto* descriptor = findCommand(result.canonical.commandId);
    if (!descriptor) { result.errorCode = "invalid_command"; return result; }
    result.commandId = descriptor->id;
    result.parameters = result.canonical.parameters;
    result.local = descriptor->effect == CommandEffect::LocalPresentation;
    result.confirmationRequired = descriptor->confirmationRequired;
    result.draftSelection = QStringList{"entry.select", "exit.select", "protocol.select"}.contains(descriptor->id);
    result.status = descriptor->secretInput == SecretInputPolicy::PrivateInput ? PromptStatus::PrivateInput : PromptStatus::Ready;
    return result;
}

ParsedCommand CommandPrompt::submit(const QString& input)
{
    const auto result = parse(input);
    if (result.status == PromptStatus::Ready && !looksSensitive(input)) {
        const auto safe = input.trimmed();
        if (history_.isEmpty() || history_.last() != safe) history_.append(safe);
        while (history_.size() > 100) history_.removeFirst();
    }
    return result;
}

} // namespace devour::tui
