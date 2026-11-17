#include "control/CommandCatalog.h"

#include <QSet>
#include <cmath>

namespace devour::control {
namespace {

CommandParameter id(const char* name, bool required = false)
{ return {QString::fromLatin1(name), ParameterType::Identifier, required, {}}; }
CommandParameter text(const char* name, bool required = false)
{ return {QString::fromLatin1(name), ParameterType::Text, required, {}}; }
CommandParameter flag(const char* name)
{ return {QString::fromLatin1(name), ParameterType::Boolean, false, {}}; }
CommandParameter integer(const char* name, bool required = false)
{ return {QString::fromLatin1(name), ParameterType::Integer, required, {}}; }
CommandParameter path(const char* name, bool required = true)
{ return {QString::fromLatin1(name), ParameterType::ProtectedPath, required, {}}; }
CommandParameter choice(const char* name, QStringList choices, bool required = true)
{ return {QString::fromLatin1(name), ParameterType::Choice, required, std::move(choices)}; }

CommandDescriptor command(const char* name, const char* cli, const char* slash,
    CommandEffect effect, Capability capability, QVector<CommandParameter> parameters = {},
    bool confirmation = false, SecretInputPolicy secret = SecretInputPolicy::None, bool priority = false)
{
    return {QString::fromLatin1(name), QString::fromLatin1(cli), QString::fromLatin1(slash), effect,
        capability, effect == CommandEffect::Mutation, confirmation, priority, secret,
        std::move(parameters), QStringLiteral("command.") + QString::fromLatin1(name)};
}

bool stableId(const QString& value)
{
    if (value.isEmpty() || value.size() > 128) return false;
    for (const QChar c : value) {
        const ushort u = c.unicode();
        if (!((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') ||
            (u >= '0' && u <= '9') || u == '-' || u == '_' || u == '.' || u == ':')) return false;
    }
    return true;
}

bool safeParameterText(const QString& value)
{
    if (value.isEmpty() || value.size() > MaximumMetadataTextLength) return false;
    for (const QChar c : value) if (c.unicode() < 0x20 || (c.unicode() >= 0x7f && c.unicode() <= 0x9f)) return false;
    const auto folded = value.toCaseFolded();
    for (const auto* marker : {"://", "-----begin", "password=", "private_key=", "privatekey=", "token="})
        if (folded.contains(QLatin1String(marker))) return false;
    return true;
}

} // namespace

const QVector<CommandDescriptor>& commandCatalog()
{
    using E = CommandEffect;
    using C = Capability;
    using S = SecretInputPolicy;
    static const QVector<CommandDescriptor> catalog{
        command("help", "help", "help", E::LocalPresentation, C::Status, {id("command")}),
        command("version", "version", "version", E::LocalPresentation, C::Status),
        command("home", "", "home", E::LocalPresentation, C::Status),
        command("quit", "", "quit", E::LocalPresentation, C::Status),
        command("plain", "plain", "plain", E::LocalPresentation, C::Status),
        command("theme", "", "theme", E::LocalPresentation, C::Status, {id("theme")}),
        command("language", "language", "language", E::Mutation, C::LanguagePreference,
            {choice("language", {"ru", "en", "de", "fr", "hi", "zh", "es"}),id("language_revision")}),
        command("status", "status", "status", E::ReadOnly, C::Status, {flag("watch")}),
        command("runtime.status", "runtime status", "runtime status", E::ReadOnly, C::Status),
        command("runtime.start", "runtime start", "runtime start", E::Mutation, C::RuntimeStart),
        command("operation.status", "operation status", "operation status", E::ReadOnly, C::Status, {id("operation_id", true)}),
        command("operation.cancel", "cancel", "cancel", E::Mutation, C::CancelOperation,
            {id("operation_id", true)}, false, S::None, true),
        command("activate", "activate", "activate", E::Mutation, C::Activation, {}, false, S::PrivateInput),
        command("recover", "recover", "recover", E::Mutation, C::Recovery),
        command("account.add", "account add", "account add", E::Mutation, C::Accounts, {}, false, S::PrivateInput),
        command("profile.operator", "profile operator", "profile operator", E::Mutation, C::KeyPool, {}, true),
        command("profile.import", "profile import", "profile import", E::Mutation, C::Activation, {}, false, S::PrivateInput),
        command("account.list", "account list", "account", E::ReadOnly, C::Accounts),
        command("account.select", "account select", "account select", E::Mutation, C::Accounts, {id("account_id", true)}, true),
        command("account.remove", "account remove", "account remove", E::Mutation, C::Accounts, {id("account_id", true)}, true),
        command("keys.list", "keys list", "keys", E::ReadOnly, C::KeyPool),
        command("keys.show", "keys show", "keys show", E::ReadOnly, C::KeyPool, {id("key_id", true)}),
        command("keys.add", "keys add", "keys add", E::Mutation, C::KeyImport, {}, false, S::PrivateInput),
        command("keys.import", "keys import", "keys import", E::Mutation, C::KeyImport, {}, false, S::PrivateInput),
        command("keys.select", "keys select", "keys select", E::Mutation, C::KeyPool, {id("key_id", true)}, true),
        command("keys.remove", "keys remove", "keys remove", E::Mutation, C::KeyPool, {id("key_id", true)}, true),
        command("keys.export", "keys export", "keys export", E::ReadOnly, C::KeyExport,
            {id("key_id", true), path("output"), flag("include_secrets")}, true, S::ProtectedDestination),
        command("connect", "connect", "connect", E::Mutation, C::Connect,
            {id("entry_id"), id("exit_id"), id("protocol"), integer("wait_seconds")}),
        command("disconnect", "disconnect", "disconnect", E::Mutation, C::Disconnect,
            {flag("emergency_owner_stop")}, false, S::None, true),
        command("reconnect", "reconnect", "reconnect", E::Mutation, C::Reconnect),
        command("entries", "entries", "entry", E::ReadOnly, C::RouteSelection),
        command("entry.select", "entry select", "entry", E::Mutation, C::RouteSelection, {id("entry_id", true)}),
        command("exits", "exits", "exit", E::ReadOnly, C::RouteSelection),
        command("exit.select", "exit select", "exit", E::Mutation, C::RouteSelection, {id("exit_id", true)}),
        command("protocols", "protocols", "protocol", E::ReadOnly, C::ProtocolSelection),
        command("protocol.select", "protocol select", "protocol", E::Mutation, C::ProtocolSelection, {id("protocol", true)}),
        command("protection.status", "protection", "protection", E::ReadOnly, C::Protection),
        command("protection.mode", "protection mode", "protection mode", E::Mutation, C::Protection,
            {choice("mode", {"normal", "strict", "no-blocking"})}, true),
        command("protection.pause", "protection pause", "protection pause", E::Mutation, C::ProtectionPause, {integer("seconds", true)}, true),
        command("protection.resume", "protection resume", "protection resume", E::Mutation, C::ProtectionPause),
        command("protection.release", "protection release", "protection release", E::Mutation, C::ProtectionRelease, {}, true),
        command("split.status", "split", "split", E::ReadOnly, C::SplitSites),
        command("split.sites", "split sites", "split sites", E::ReadOnly, C::SplitSites),
        command("split.sites.mode", "split sites mode", "split sites mode", E::Mutation, C::SplitSites,
            {choice("mode", {"off", "bypass", "inverse"})}, true),
        command("split.sites.add", "split sites add", "split sites add", E::Mutation, C::SplitSites, {text("site", true)}),
        command("split.sites.remove", "split sites remove", "split sites remove", E::Mutation, C::SplitSites, {id("site_id", true)}),
        command("split.sites.apply", "split sites apply", "split sites apply", E::Mutation, C::SplitSites, {}, true),
        command("split.apps", "split apps", "split apps", E::ReadOnly, C::SplitApplications),
        command("split.apps.mode", "split apps mode", "split apps mode", E::Mutation, C::SplitApplications,
            {choice("mode", {"off", "bypass", "inverse"})}, true),
        command("split.apps.add", "split apps add", "split apps add", E::Mutation, C::SplitApplications, {path("application")}),
        command("split.apps.remove", "split apps remove", "split apps remove", E::Mutation, C::SplitApplications, {id("application_id", true)}),
        command("split.apps.apply", "split apps apply", "split apps apply", E::Mutation, C::SplitApplications, {}, true),
        command("split.sites.discard", "split sites discard", "split sites discard", E::Mutation, C::SplitSites),
        command("split.apps.discard", "split apps discard", "split apps discard", E::Mutation, C::SplitApplications),
        command("lan.status", "lan", "lan", E::ReadOnly, C::PhysicalLan),
        command("lan.allow", "lan allow", "lan allow", E::Mutation, C::PhysicalLan, {}, true),
        command("lan.deny", "lan deny", "lan deny", E::Mutation, C::PhysicalLan),
        command("local-networks.list", "local-networks", "local-networks", E::ReadOnly, C::LocalNetworks),
        command("local-networks.join", "local-networks join", "local-networks join", E::Mutation, C::LocalNetworks,
            {id("network_id"),id("source_binding")}, true, S::PrivateInput),
        command("local-networks.leave", "local-networks leave", "local-networks leave", E::Mutation, C::LocalNetworks,
            {id("network_id", true),id("source_binding")}, true),
        command("local-networks.create", "local-networks create", "local-networks create", E::Mutation, C::LocalNetworks,
            {text("label", true),id("entry_id"),id("source_binding")}, true),
        command("local-networks.remove", "local-networks remove", "local-networks remove", E::Mutation, C::LocalNetworks,
            {id("network_id", true),id("source_binding")}, true),
        command("local-networks.invite", "local-networks invite", "local-networks invite", E::Mutation, C::LocalNetworks,
            {id("network_id", true), path("output"),id("source_binding")}, true, S::ProtectedDestination),
        command("local-networks.refresh", "local-networks refresh", "local-networks refresh", E::Mutation, C::LocalNetworks, {id("source_binding")}),
        command("local-networks.kick", "local-networks kick", "local-networks kick", E::Mutation, C::LocalNetworks,
            {id("network_id", true),id("device_id", true),id("source_binding")}, true),
        command("local-networks.activate", "local-networks activate", "local-networks activate", E::Mutation, C::LocalNetworks,
            {id("network_id", true),flag("active"),id("source_binding")}, true),
        command("local-networks.rename", "local-networks rename", "local-networks rename", E::Mutation, C::LocalNetworks,
            {id("network_id", true),text("label", true),id("source_binding")}, true),
        command("local-networks.aux-connect", "local-networks aux-connect", "local-networks aux-connect", E::Mutation, C::LocalNetworks,
            {path("profile_path"),text("routes", true),id("server_name")}, true),
        command("local-networks.aux-stop", "local-networks aux-stop", "local-networks aux-stop", E::Mutation, C::LocalNetworks, {id("source_binding")}),
        command("local-networks.aux-release", "local-networks aux-release", "local-networks aux-release", E::Mutation, C::LocalNetworks, {}, true),
        command("profile.renew", "profile renew", "profile renew", E::Mutation, C::ProfileRenewal),
        command("logs", "logs", "logs", E::ReadOnly, C::Logs, {flag("follow"),id("generation"),id("sequence"),integer("limit")}),
        command("logs.export", "logs export", "logs export", E::ReadOnly, C::Logs, {path("output"),id("generation"),id("sequence"),integer("limit")}),
        command("diagnostics", "diagnostics", "diagnostics", E::ReadOnly, C::Diagnostics),
        command("diagnostics.check", "diagnostics check", "diagnostics check", E::Mutation, C::Diagnostics),
        command("diagnostics.cancel", "diagnostics cancel", "diagnostics cancel", E::Mutation, C::Diagnostics, {id("job_id",true)}),
        command("diagnostics.export", "diagnostics export", "diagnostics export", E::Mutation, C::Diagnostics, {path("output")}),
        command("diagnostics.submit", "diagnostics submit", "diagnostics submit", E::Mutation, C::Diagnostics,
            {id("job_id", true),id("preview_revision")}, true),
        command("update.check", "update check", "update check", E::Mutation, C::UpdateDiscovery),
        command("mode.status", "mode", "mode", E::ReadOnly, C::Status),
        command("mode.system", "mode system", "mode system", E::Mutation, C::SystemMode, {}, true),
        command("mode.proxy", "mode proxy", "mode proxy", E::Mutation, C::ProxyMode, {}, true),
        command("proxy.status", "proxy status", "proxy", E::ReadOnly, C::ProxyMode),
        command("proxy.apply", "proxy apply", "proxy apply", E::Mutation, C::DesktopProxy, {}, true),
        command("proxy.restore", "proxy restore", "proxy restore", E::Mutation, C::DesktopProxy),
        command("proxy.env", "proxy env", "proxy env", E::ReadOnly, C::ProxyEnvironment,
            {choice("shell", {"posix", "powershell", "cmd"}, false)}),
        command("install-server", "install-server", "install-server", E::Mutation, C::ServerProvisioning,
            {text("host", true), integer("port"), id("user", true), text("host_key_fingerprint", true)}, true, S::PrivateInput),
    };
    return catalog;
}

const CommandDescriptor* findCommand(const QString& id)
{
    for (const auto& descriptor : commandCatalog()) if (descriptor.id == id) return &descriptor;
    return nullptr;
}

bool validateCommandParameters(const CommandDescriptor& descriptor, const QJsonObject& parameters, QString* invalidParameter)
{
    auto fail = [&](const QString& name) { if (invalidParameter) *invalidParameter = name; return false; };
    if (invalidParameter) invalidParameter->clear();
    for (auto it = parameters.begin(); it != parameters.end(); ++it) {
        bool known = false;
        for (const auto& parameter : descriptor.parameters) if (parameter.name == it.key()) { known = true; break; }
        if (!known) return fail(it.key());
    }
    for (const auto& parameter : descriptor.parameters) {
        if (!parameters.contains(parameter.name)) {
            if (parameter.required) return fail(parameter.name);
            continue;
        }
        const auto value = parameters.value(parameter.name);
        switch (parameter.type) {
        case ParameterType::Identifier:
            if (!value.isString() || !stableId(value.toString())) return fail(parameter.name);
            break;
        case ParameterType::Text:
        case ParameterType::ProtectedPath:
            // Ownership/type/link/permission checks happen at the frontend's file
            // boundary. A valid string here does not authorize opening a file.
            if (!value.isString() || !safeParameterText(value.toString())) return fail(parameter.name);
            break;
        case ParameterType::Boolean:
            if (!value.isBool()) return fail(parameter.name);
            break;
        case ParameterType::Integer: {
            const auto number = value.toDouble(-1);
            if (!value.isDouble() || !std::isfinite(number) || number < 0 || number > 2147483647 || std::floor(number) != number)
                return fail(parameter.name);
            if ((parameter.name == "seconds" && number == 0) || (parameter.name == "port" && (number == 0 || number > 65535)))
                return fail(parameter.name);
            break;
        }
        case ParameterType::Choice:
            if (!value.isString() || !parameter.choices.contains(value.toString())) return fail(parameter.name);
            break;
        }
    }
    if (descriptor.id == "keys.export" && !parameters.value("include_secrets").toBool(false)) return fail("include_secrets");
    return true;
}

bool validateCommandCatalog(QString* failure)
{
    auto fail = [&](const QString& reason) { if (failure) *failure = reason; return false; };
    if (failure) failure->clear();
    if (commandCatalog().isEmpty()) return fail("empty_catalog");
    QSet<QString> ids;
    for (const auto& descriptor : commandCatalog()) {
        if (!stableId(descriptor.id) || ids.contains(descriptor.id) || capabilityId(descriptor.capability).isEmpty() ||
            descriptor.messageKey.isEmpty() || (descriptor.cliPath.isEmpty() && descriptor.slashPath.isEmpty())) return fail("invalid_descriptor");
        ids.insert(descriptor.id);
        if (descriptor.effect != CommandEffect::Mutation && descriptor.mayStartRuntime) return fail("read_only_autostart");
        if (descriptor.priorityStopLane && descriptor.id != "disconnect" && descriptor.id != "operation.cancel") return fail("invalid_stop_lane");
        QSet<QString> parameterNames;
        for (const auto& parameter : descriptor.parameters) {
            if (!stableId(parameter.name) || parameterNames.contains(parameter.name) ||
                (parameter.type == ParameterType::Choice && parameter.choices.isEmpty())) return fail("invalid_parameter_descriptor");
            for (const auto* forbidden : {"password", "key", "secret", "config", "url", "invitation"})
                if (parameter.name == QLatin1String(forbidden)) return fail("secret_parameter_descriptor");
            parameterNames.insert(parameter.name);
        }
    }
    return true;
}

} // namespace devour::control
