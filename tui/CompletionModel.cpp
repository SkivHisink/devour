#include "tui/CompletionModel.h"
#include "tui/CommandPrompt.h"
#include "tui/TuiTheme.h"

#include <QSet>
#include <QCoreApplication>
#include <algorithm>

namespace devour::tui {
using namespace control;
namespace {
QString safeLabel(QString value, int maximum)
{
    return fitTerminalText(std::move(value), maximum);
}
CapabilityStatus capability(const ClientSnapshot& snapshot, Capability wanted)
{
    for (const auto& value : snapshot.capabilities) if (value.capability == wanted) return value;
    return {wanted, false, CapabilityReason::BackendUnavailable};
}
QString description(const CommandDescriptor& descriptor)
{
    if (descriptor.id == "connect") return QCoreApplication::translate("Tui", "Connect");
    if (descriptor.id == "disconnect") return QCoreApplication::translate("Tui", "Disconnect");
    if (descriptor.id == "reconnect") return QCoreApplication::translate("Tui", "Reconnect");
    if (descriptor.id.startsWith("keys.")) return QCoreApplication::translate("Tui", "Keys & accounts");
    if (descriptor.id.startsWith("protection.")) return QCoreApplication::translate("Tui", "Protection");
    if (descriptor.id == "entries" || descriptor.id == "entry.select") return QCoreApplication::translate("Tui", "Entries");
    if (descriptor.id == "exits" || descriptor.id == "exit.select") return QCoreApplication::translate("Tui", "Exits");
    if (descriptor.id == "protocols" || descriptor.id == "protocol.select") return QCoreApplication::translate("Tui", "Protocols");
    if (descriptor.id.startsWith("logs")) return QCoreApplication::translate("Tui", "Logs & diagnostics");
    return descriptor.cliPath.isEmpty() ? descriptor.slashPath : descriptor.cliPath;
}
}

QVector<CompletionItem> CompletionModel::complete(const QString& input, const ClientSnapshot& snapshot, int columns)
{
    QVector<CompletionItem> result;
    if (input.size() > 4096 || CommandPrompt::looksSensitive(input) || input.contains('\n') || input.contains('\r')) return result;
    if (!input.startsWith('/')) return result;
    const int labelLength = std::max(8, std::min(40, columns - 34));
    const bool stale = snapshot.cachedMetadataStale || snapshot.lastUpdateAgeMilliseconds.value_or(0) > 5000;
    const QString raw = input.mid(1);
    const bool trailing = !raw.isEmpty() && raw.back().isSpace();
    bool valid = false;
    auto words = CommandPrompt::tokens(raw, &valid);
    if (!valid) return result;
    const QString last = trailing || words.isEmpty() ? QString{} : words.takeLast();
    const QString prefix = words.isEmpty() ? QString{} : words.join(' ') + ' ';
    QSet<QString> added;
    auto add = [&](QString replacement, QString id, QString label, bool available, QString reason) {
        if (result.size() >= 6 || added.contains(replacement)) return;
        added.insert(replacement);
        result.append({std::move(replacement), std::move(id), safeLabel(std::move(label), labelLength), available, std::move(reason), stale,
            ClientSnapshotSchema, snapshot.revision});
    };
    // Route choices are stable IDs even when translated labels share a name.
    const QVector<RouteChoiceSnapshot>* choices = nullptr;
    if (words == QStringList{"exit"}) choices = &snapshot.exits;
    else if (words == QStringList{"entry"}) choices = &snapshot.entries;
    else if (words == QStringList{"protocol"}) choices = &snapshot.protocols;
    else if (words == QStringList{"connect", "--exit"}) choices = &snapshot.exits;
    else if (words == QStringList{"connect", "--entry"}) choices = &snapshot.entries;
    else if (words == QStringList{"connect", "--protocol"}) choices = &snapshot.protocols;
    if (choices) {
        for (const auto& item : *choices) if (item.id.startsWith(last, Qt::CaseInsensitive) || item.label.startsWith(last, Qt::CaseInsensitive))
            add('/' + prefix + item.id, item.id, item.label, item.available, item.available ? QString{} : capabilityReasonId(item.reason));
        return result;
    }
    if (words.size() == 2 && ((words[0] == "keys" && QStringList{"select", "remove", "show", "export"}.contains(words[1])) ||
        (words[0] == "account" && QStringList{"select", "remove"}.contains(words[1])))) {
        const auto& metadata = words[0] == "keys" ? snapshot.keys : snapshot.accounts;
        for (const auto& item : metadata) if (item.id.startsWith(last, Qt::CaseInsensitive) || item.label.startsWith(last, Qt::CaseInsensitive))
            add('/' + prefix + item.id, item.id, item.label, true, {});
        return result;
    }
    // Catalog path components first. No fuzzy execution or first-candidate dispatch.
    const QString seeking = prefix + last;
    for (const auto& descriptor : commandCatalog()) {
        if (descriptor.slashPath.isEmpty() || !descriptor.slashPath.startsWith(seeking)) continue;
        const auto capabilityState = capability(snapshot, descriptor.capability);
        const bool local = descriptor.effect == CommandEffect::LocalPresentation;
        const QStringList path = descriptor.slashPath.split(' ');
        if (path.size() <= words.size()) continue;
        const QString candidate = path.mid(0, words.size() + 1).join(' ');
        add('/' + candidate, descriptor.id, description(descriptor), local || capabilityState.available,
            local || capabilityState.available ? QString{} : capabilityReasonId(capabilityState.reason));
    }
    // Complete admitted parameter values and named connect flags locally.
    for (const auto& descriptor : commandCatalog()) {
        if (descriptor.slashPath != words.join(' ')) continue;
        if (descriptor.secretInput == SecretInputPolicy::PrivateInput) continue;
        for (const auto& parameter : descriptor.parameters) {
            for (const auto& choice : parameter.choices) if (choice.startsWith(last))
                add('/' + prefix + choice, choice, choice, true, {});
            if (descriptor.id == "connect") {
                QString flag = parameter.name;
                if (flag == "entry_id") flag = "entry";
                if (flag == "exit_id") flag = "exit";
                flag.replace('_', '-');
                flag.prepend("--");
                if (flag.startsWith(last)) add('/' + prefix + flag, flag, description(descriptor), true, {});
            }
        }
    }
    return result;
}

} // namespace devour::tui
