#include "control/RuntimePresentationTranslations.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>
#include <QVector>

#include <algorithm>
#include <cmath>
#include <utility>

namespace devour::control {
namespace {

constexpr int MaximumDepth = 4;
constexpr int MaximumRecipes = 2048;
constexpr int MaximumNodes = 8192;
constexpr qsizetype MaximumText = 4096;
constexpr qsizetype MaximumRecipeBytes = 256 * 1024;

enum Role : quint32 {
    Protocol = 1U << 0, Route = 1U << 1, Progress = 1U << 2,
    Attempt = 1U << 3, Start = 1U << 4, Home = 1U << 5,
    Recovery = 1U << 6, Unavailable = 1U << 7, Devices = 1U << 8,
    Local = 1U << 9, City = 1U << 10,
};

struct Entry {
    int id;
    const char* context;
    const char* source;
    quint32 roles;
    int arguments;
};

// Stable wire ids: append new entries; never reuse/reorder an existing id.
// The sole composition opcode reproduces connectionProgress's literal space
// between its translated base message and translated attempt suffix.
constexpr Entry Dictionary[]{
    {0, nullptr, "%1 %2", Progress, 2},
    {1, "devour::app::ApplicationController", "Shadowsocks", Protocol, 0},
    {2, "devour::app::ApplicationController", "VLESS + TLS", Protocol, 0},
    {3, "devour::app::ApplicationController", "%1 (%2)", Route, 2},
    {4, "devour::app::ApplicationController", "Preparing the connection...", Progress, 0},
    {5, "devour::app::ApplicationController", "%1 is not responding...", Progress, 1},
    {6, "devour::app::ApplicationController", "%1 is not responding - trying %2", Progress, 2},
    {7, "devour::app::ApplicationController", "Connecting to %1...", Progress, 1},
    {8, "devour::app::ApplicationController", "(attempt %1 of %2)", Attempt, 2},
    {9, "devour::app::ApplicationController", "Update Devour to connect.", Start, 0},
    {10, "devour::app::ApplicationController", "Connection settings need to be refreshed. Check your internet connection.", Start, 0},
    {11, "devour::app::ApplicationController", "Could not reach the server. Check your internet connection.", Start | Home, 0},
    {12, "devour::app::ApplicationController", "Could not verify the connection settings. Try again later.", Start, 0},
    {13, "devour::app::ApplicationController", "The VPN service is preparing the connection. Retrying automatically.", Start, 0},
    {14, "devour::app::ApplicationController", "The app and VPN service do not match. Run the installer to repair the app.", Start | Home, 0},
    {15, "devour::app::ApplicationController", "Cannot reach the VPN service. Retrying shortly.", Start | Home, 0},
    {16, "devour::app::ApplicationController", "Access for this device was revoked. Get a new key from your VPN provider.", Start | Home, 0},
    {17, "devour::app::ApplicationController", "The server refused authorization. Check the key with your VPN provider.", Start, 0},
    {18, "devour::app::ApplicationController", "Updating connection settings. Please wait.", Start | Home, 0},
    {19, "devour::app::ApplicationController", "Connection settings are not ready yet. Try again later.", Start, 0},
    {20, "devour::app::ApplicationController", "Check VPN protection in Settings before connecting.", Start, 0},
    {21, "devour::app::ApplicationController", "The recovery component could not be verified. Run the Devour installer again.", Recovery, 0},
    {22, "devour::app::ApplicationController", "Recovery was not started because administrator confirmation was not granted.", Recovery, 0},
    {23, "devour::app::ApplicationController", "Checking protection and restoring internet access.", Recovery, 0},
    {24, "devour::app::ApplicationController", "Recovery is still running. Please wait.", Recovery, 0},
    {25, "devour::app::ApplicationController", "Internet access has been restored.", Recovery, 0},
    {26, "devour::app::ApplicationController", "The VPN service is still running. Blocking has not been removed.", Recovery, 0},
    {27, "devour::app::ApplicationController", "Could not restore internet access. Try again.", Recovery, 0},
    {28, "devour::app::ApplicationController", "The recovery component is unavailable on this platform.", Recovery, 0},
    {29, "devour::app::ApplicationController", "That key is incomplete or mistyped.", Home, 0},
    {30, "devour::app::ApplicationController", "This key is already bound to a device. Use another key.", Home, 0},
    {31, "devour::app::ApplicationController", "The server could not set up the connection. Try again later.", Home, 0},
    {32, "devour::app::ApplicationController", "The plan's device limit has been reached. Remove an old device or use another key.", Home, 0},
    {33, "devour::app::ApplicationController", "Update Devour to continue activation.", Home, 0},
    {34, "devour::app::ApplicationController", "The computer's date and time differ from the server. Check the clock and try again.", Home, 0},
    {35, "devour::app::ApplicationController", "The VPN engine stopped unexpectedly. Try another protocol.", Home, 0},
    {36, "devour::app::ApplicationController", "The VPN engine could not start. Try another protocol.", Home, 0},
    {37, "devour::app::ApplicationController", "Windows uses an incompatible or unverified VPN driver. Update that VPN or choose another protocol. Devour does not change shared drivers automatically.", Home, 0},
    {38, "devour::app::ApplicationController", "Internet is unavailable. Devour will reconnect automatically when it returns.", Home, 0},
    {39, "devour::app::ApplicationController", "Another VPN carries internet traffic. Turn it off and try again.", Home, 0},
    {40, "devour::app::ApplicationController", "VPN adapter \"%1\" carries internet traffic. Devour cannot run alongside it. Turn it off and try again.", Home, 1},
    {41, "devour::app::ApplicationController", "The other VPN cannot be used with blocking enabled. Choose Do not block internet or turn off the other VPN.", Home, 0},
    {42, "devour::app::ApplicationController", "VPN \"%1\" cannot be used with blocking enabled. Choose Do not block internet or turn off that VPN.", Home, 1},
    {43, "devour::app::ApplicationController", "Windows could not check the other VPNs. Choose Do not block internet or try again.", Home, 0},
    {44, "devour::app::ApplicationController", "Could not verify access to the local network. Refresh the connection and try again.", Home, 0},
    {45, "devour::app::ApplicationController", "Could not update the exceptions. Connect again.", Home, 0},
    {46, "devour::app::ApplicationController", "The VPN service has not confirmed a protected reconnect. Try again or disconnect first.", Home, 0},
    {47, "devour::app::ApplicationController", "Antivirus software or a proxy is intercepting the secure connection. Add Devour to its exceptions.", Home, 0},
    {48, "devour::app::ApplicationController", "The server is temporarily unavailable. Retrying automatically; you can also try again.", Home, 0},
    {49, "devour::app::ApplicationController", "This VPN protocol is unavailable. Choose another protocol.", Home, 0},
    {50, "devour::app::ApplicationController", "Could not find the VPN server address. Check your internet connection.", Home, 0},
    {51, "devour::app::ApplicationController", "The VPN server did not respond. Try another connection.", Home, 0},
    {52, "devour::app::ApplicationController", "The VPN server did not establish a connection. Try another connection.", Home, 0},
    {53, "devour::app::ApplicationController", "The VPN connection is not passing traffic. Trying another connection.", Home, 0},
    {54, "devour::app::ApplicationController", "The VPN server could not be verified. Refresh settings or try another connection.", Home, 0},
    {55, "devour::app::ApplicationController", "The VPN server did not accept the connection settings. Refresh settings or try another connection.", Home, 0},
    {56, "devour::app::ApplicationController", "The previous VPN connection could not be cleaned up. Send a report from About.", Home, 0},
    {57, "devour::app::ApplicationController", "Windows did not finish preparing the VPN adapter. Wait and try again; if this repeats, restart the computer.", Home, 0},
    {58, "devour::app::ApplicationController", "The server could not verify this device. Update the app and try again.", Home, 0},
    {59, "devour::app::ApplicationController", "The subscription is inactive. Contact your VPN provider.", Home, 0},
    {60, "devour::app::ApplicationController", "The plan's traffic allowance is used up. Contact your VPN provider.", Home, 0},
    {61, "devour::app::ApplicationController", "The provider has no available connections for this device. Contact your VPN provider.", Home, 0},
    {62, "devour::app::ApplicationController", "The app and VPN service have different versions. Run the installer again.", Home, 0},
    {63, "devour::app::ApplicationController", "The connection settings could not be applied. Try another protocol.", Home, 0},
    {64, "devour::app::ApplicationController", "Could not apply VPN network settings. Try again.", Home, 0},
    {65, "devour::app::ApplicationController", "The server did not respond in time. Try again.", Home, 0},
    {66, "devour::app::ApplicationController", "Activation cancelled. You can try again.", Home, 0},
    {67, "devour::app::ApplicationController", "Could not connect. Try again.", Home, 0},
    {68, "devour::app::ApplicationController", "The VPN service is finishing another operation. Please wait and try again.", Home, 0},
    {69, "devour::app::ApplicationController", "The VPN service is restoring the connection. It will try again automatically.", Home, 0},
    {70, "devour::app::ApplicationController", "The VPN service needs fresh connection settings. Check the computer's date and time.", Home, 0},
    {71, "devour::app::ApplicationController", "Finish activation and try again.", Home, 0},
    {72, "devour::app::ApplicationController", "The key was not accepted: it may be revoked, replaced or mistyped. Get the current key from your VPN provider.", Home, 0},
    {73, "devour::app::ApplicationController", "Too many attempts. Try again later.", Home, 0},
    {74, "devour::app::ApplicationController", "Activation could not be completed. Try again.", Home, 0},
    {75, "devour::app::ApplicationController", "%1 is unavailable because its component is missing. Run the installer again or choose another protocol.", Unavailable, 1},
    {76, "devour::app::ApplicationController", "%1 is unavailable because Windows denied access to its component. Check antivirus software or choose another protocol.", Unavailable, 1},
    {77, "devour::app::ApplicationController", "%1 is unavailable because its component could not be verified. Run the installer again or choose another protocol.", Unavailable, 1},
    {78, "devour::app::ApplicationController", "%1 is unavailable because its network driver is unavailable. Run the installer again or choose another protocol.", Unavailable, 1},
    {79, "devour::app::ApplicationController", "%1 is unavailable because its component could not be prepared. Run the installer again or choose another protocol.", Unavailable, 1},
    {80, "devour::app::ApplicationController", "The authenticated VPN service control is unavailable.", Home, 0},
    {81, "devour::app::ApplicationController", "The VPN service is still finishing another operation.", Home, 0},
    {82, "devour::app::ApplicationController", "The VPN service has not confirmed disconnection yet. Retrying automatically.", Home, 0},
    {83, "devour::app::ApplicationController", "Could not confirm VPN cleanup. Automatic retries have stopped. Try Connect again or press Disconnect to retry.", Home, 0},
    {1001, "devour::app::ClientDevicesController", "The result of the last change is unknown. You can retry the saved request.", Devices, 0},
    {1002, "devour::app::ClientDevicesController", "The server confirmed the sign-out.", Devices, 0},
    {1003, "devour::app::ClientDevicesController", "The server accepted the sign-out; removing VPN access is not confirmed yet.", Devices, 0},
    {1004, "devour::app::ClientDevicesController", "Secure change storage is unavailable, so device changes are turned off.", Devices, 0},
    {1005, "devour::app::ClientDevicesController", "The server does not offer device management.", Devices, 0},
    {1006, "devour::app::ClientDevicesController", "Could not load the device list. Try again.", Devices, 0},
    {2001, "LocalNetworkController", "Applying local-network routes. The VPN will reconnect.", Local, 0},
    {2002, "LocalNetworkController", "Local-network access expired. Refresh to reconnect safely.", Local, 0},
    {2003, "LocalNetworkController", "The change was saved, but the room list could not be refreshed. Refresh the list before making another change.", Local, 0},
    {2004, "LocalNetworkController", "Your plan's room ownership limit has been reached. Close a room to create another.", Local, 0},
    {2005, "LocalNetworkController", "Your plan's saved-room limit has been reached. Leave a room to save another.", Local, 0},
    {2006, "LocalNetworkController", "This server has not confirmed support for this room action. Refresh the list or ask the operator to update it.", Local, 0},
    {2007, "LocalNetworkController", "Your current access does not include local networks.", Local, 0},
    {2008, "LocalNetworkController", "Enter a valid network name and entry point.", Local, 0},
    {2009, "LocalNetworkController", "The invitation is invalid or expired.", Local, 0},
    {2010, "LocalNetworkController", "Only the owner can change this network.", Local, 0},
    {2011, "LocalNetworkController", "Close the network to remove its owner.", Local, 0},
    {2012, "LocalNetworkController", "This server supports one saved room per entry. Ask the operator to update it.", Local, 0},
    {2013, "LocalNetworkController", "The network is full.", Local, 0},
    {2014, "LocalNetworkController", "The local-network route limit has been reached. Deactivate a room or remove members before trying again.", Local, 0},
    {2015, "LocalNetworkController", "Could not update the local network. Refresh and try again.", Local, 0},
    {3001, "City", "Novosibirsk", City, 0},
    {3002, "City", "Moscow", City, 0},
    {3003, "City", "Gdańsk", City, 0},
    {3004, "City", "Frankfurt", City, 0},
};

const Entry* entryFor(int id)
{
    for (const auto& entry : Dictionary) if (entry.id == id) return &entry;
    return nullptr;
}

QString translated(const Entry& entry)
{
    return entry.context ? QCoreApplication::translate(entry.context, entry.source)
                         : QString::fromUtf8(entry.source);
}

const QRegularExpression& placeholderExpression()
{
    static const QRegularExpression expression(QStringLiteral("%([1-9][0-9]?)"));
    return expression;
}

// A translated template may reorder or repeat its placeholders. Repeated
// captures are backreferences so the same argument cannot acquire two values.
bool templatePattern(const QString& text, int arguments, QString* pattern)
{
    if (text.size() > MaximumText) return false;
    QString result;
    QSet<int> used;
    qsizetype position = 0;
    auto matches = placeholderExpression().globalMatch(text);
    while (matches.hasNext()) {
        const auto match = matches.next();
        const int argument = match.captured(1).toInt();
        if (argument < 1 || argument > arguments) return false;
        result += QRegularExpression::escape(text.mid(position, match.capturedStart() - position));
        if (used.contains(argument)) result += QStringLiteral("\\k<a%1>").arg(argument);
        else {
            result += QStringLiteral("(?<a%1>.*?)").arg(argument);
            used.insert(argument);
        }
        position = match.capturedEnd();
    }
    result += QRegularExpression::escape(text.mid(position));
    if (used.size() != arguments) return false;
    *pattern = std::move(result);
    return true;
}

bool stableProtocol(const QString& value)
{
    for (const auto* protocol : {"WireGuard", "AmneziaWG", "VMess", "Trojan",
            "VLESS / Reality", "Hysteria2", "OpenVPN", "VPN"})
        if (value == QLatin1String(protocol)) return true;
    return false;
}

bool positiveDecimal(const QString& value)
{
    bool ok = false;
    const auto number = value.toULongLong(&ok);
    return ok && number > 0U && QString::number(number) == value;
}

quint32 argumentRole(const Entry& entry, int index)
{
    if (entry.id == 0) return index == 0 ? Progress : Attempt;
    if (entry.roles & Route) return index == 1 ? Protocol : 0U;
    if (entry.roles & Progress) return Route;
    if (entry.roles & Unavailable) return Protocol;
    return 0U;
}

QJsonObject makeRecipe(int id, const QJsonArray& arguments)
{
    return {{QStringLiteral("id"), id}, {QStringLiteral("args"), arguments}};
}

bool matchRecipe(const QString&, quint32, int, QJsonObject*, bool = true);

bool matchedArguments(const Entry& entry, const QRegularExpressionMatch& match,
    int depth, QJsonArray* arguments)
{
    for (int index = 0; index < entry.arguments; ++index) {
        const auto literal = match.captured(QStringLiteral("a%1").arg(index + 1));
        if (literal.size() > MaximumText) return false;
        const auto nestedRole = argumentRole(entry, index);
        QJsonObject nested;
        if (nestedRole && matchRecipe(literal, nestedRole, depth + 1, &nested))
            arguments->append(nested);
        else {
            if (nestedRole && !(nestedRole == Protocol && stableProtocol(literal))) return false;
            if ((entry.roles & Attempt) && !positiveDecimal(literal)) return false;
            arguments->append(literal);
        }
    }
    return true;
}

bool matchProgressComposition(const QString& text, int depth, QJsonObject* recipe)
{
    if (depth >= MaximumDepth) return false;
    for (const auto& suffix : Dictionary) {
        if (!(suffix.roles & Attempt)) continue;
        QString pattern;
        if (!templatePattern(translated(suffix), suffix.arguments, &pattern)) continue;
        const QRegularExpression expression(QStringLiteral("\\A(?<base>.+) ") + pattern + QStringLiteral("\\z"),
            QRegularExpression::DotMatchesEverythingOption);
        const auto match = expression.match(text);
        if (!match.hasMatch()) continue;
        QJsonObject base;
        if (!matchRecipe(match.captured(QStringLiteral("base")), Progress, depth + 1, &base, false)) continue;
        QJsonArray arguments;
        if (!matchedArguments(suffix, match, depth + 1, &arguments)) continue;
        *recipe = makeRecipe(0, QJsonArray{base, makeRecipe(suffix.id, arguments)});
        return true;
    }
    return false;
}

bool matchRecipe(const QString& text, quint32 role, int depth, QJsonObject* recipe, bool composition)
{
    if (depth > MaximumDepth || text.isEmpty() || text.size() > MaximumText) return false;
    if (role == Progress && composition && matchProgressComposition(text, depth, recipe)) return true;
    QVector<const Entry*> candidates;
    for (const auto& entry : Dictionary)
        if (entry.id && (entry.roles & role)) candidates.append(&entry);
    // Exact/static and more specific templates precede broad placeholders.
    std::stable_sort(candidates.begin(), candidates.end(), [](const Entry* left, const Entry* right) {
        const bool leftStatic = left->arguments == 0;
        const bool rightStatic = right->arguments == 0;
        if (leftStatic != rightStatic) return leftStatic;
        return QString::fromUtf8(left->source).size() > QString::fromUtf8(right->source).size();
    });
    for (const auto* entry : candidates) {
        QString pattern;
        if (!templatePattern(translated(*entry), entry->arguments, &pattern)) continue;
        const QRegularExpression expression(QStringLiteral("\\A") + pattern + QStringLiteral("\\z"),
            QRegularExpression::DotMatchesEverythingOption);
        const auto match = expression.match(text);
        if (!match.hasMatch()) continue;
        QJsonArray arguments;
        if (!matchedArguments(*entry, match, depth, &arguments)) continue;
        *recipe = makeRecipe(entry->id, arguments);
        return true;
    }
    return false;
}

bool arrayIndex(const QString& text, int maximum, int* index)
{
    bool ok = false;
    const int parsed = text.toInt(&ok);
    if (!ok || parsed < 0 || parsed >= maximum || QString::number(parsed) != text) return false;
    *index = parsed;
    return true;
}

quint32 pathRole(const QString& path)
{
    if (path == QStringLiteral("properties.activeRouteSummary") ||
        path == QStringLiteral("properties.standbyRouteSummary")) return Route;
    if (path == QStringLiteral("properties.activeProtocolName")) return Protocol;
    if (path == QStringLiteral("properties.connectionProgress")) return Progress;
    if (path == QStringLiteral("properties.startUnavailableReason")) return Start;
    if (path == QStringLiteral("properties.homeActionError")) return Home;
    if (path == QStringLiteral("properties.protectionRecoveryMessage")) return Recovery;
    if (path == QStringLiteral("models.devicesController.message")) return Devices;
    if (path == QStringLiteral("models.localNetworkController.message")) return Local;
    const auto parts = path.split(u'.');
    int index = 0;
    if (parts.size() == 3 && parts[0] == QStringLiteral("properties") &&
        parts[1] == QStringLiteral("unavailableProtocolMessages") && arrayIndex(parts[2], 512, &index)) return Unavailable;
#if defined(__ANDROID__)
    // CityNames::display deliberately preserves desktop labels. Keep the same
    // platform boundary instead of translating operator labels on Windows.
    if (parts.size() == 4 && parts[0] == QStringLiteral("properties") &&
        parts[1] == QStringLiteral("entryServers") && arrayIndex(parts[2], 512, &index) &&
        parts[3] == QStringLiteral("city")) return City;
    if (parts.size() == 5 && parts[0] == QStringLiteral("properties") &&
        parts[1] == QStringLiteral("exits") && parts[2] == QStringLiteral("options") &&
        arrayIndex(parts[3], 512, &index) && parts[4] == QStringLiteral("label")) return City;
#endif
    return 0U;
}

QJsonValue leafValue(const QJsonObject& presentation, const QString& path)
{
    QJsonValue value(presentation);
    for (const auto& part : path.split(u'.')) {
        if (value.isObject()) value = value.toObject().value(part);
        else if (value.isArray()) {
            const auto array = value.toArray();
            int index = 0;
            if (!arrayIndex(part, array.size(), &index)) return {};
            value = array.at(index);
        } else return {};
    }
    return value;
}

bool validateRecipe(const QJsonObject& raw, quint32 role, const QString& ownerLeaf,
    int depth, int* nodes, QJsonObject* checked)
{
    if (depth > MaximumDepth || ++*nodes > MaximumNodes || raw.size() != 2 ||
        !raw.contains(QStringLiteral("id")) || !raw.value(QStringLiteral("id")).isDouble() ||
        !raw.value(QStringLiteral("args")).isArray()) return false;
    const auto number = raw.value(QStringLiteral("id")).toDouble(-1.0);
    if (!std::isfinite(number) || number < 0.0 || number > 100000.0 || std::floor(number) != number) return false;
    const auto* entry = entryFor(static_cast<int>(number));
    if (!entry || !(entry->roles & role)) return false;
    const auto input = raw.value(QStringLiteral("args")).toArray();
    if (input.size() != entry->arguments) return false;
    QJsonArray arguments;
    for (int index = 0; index < input.size(); ++index) {
        const auto nestedRole = argumentRole(*entry, index);
        if (input[index].isString()) {
            const auto literal = input[index].toString();
            if (literal.size() > MaximumText || !ownerLeaf.contains(literal) ||
                (nestedRole && !(nestedRole == Protocol && stableProtocol(literal))) ||
                ((entry->roles & Attempt) && !positiveDecimal(literal))) return false;
            arguments.append(literal);
        } else if (input[index].isObject() && nestedRole) {
            QJsonObject nested;
            if (!validateRecipe(input[index].toObject(), nestedRole, ownerLeaf, depth + 1, nodes, &nested)) return false;
            arguments.append(nested);
        } else return false;
    }
    *checked = makeRecipe(entry->id, arguments);
    return true;
}

bool renderRecipe(const QJsonObject& recipe, int depth, QString* rendered)
{
    if (depth > MaximumDepth) return false;
    const auto* entry = entryFor(recipe.value(QStringLiteral("id")).toInt(-1));
    if (!entry) return false;
    const auto input = recipe.value(QStringLiteral("args")).toArray();
    QStringList arguments;
    for (const auto& value : input) {
        if (value.isString()) arguments.append(value.toString());
        else {
            QString nested;
            if (!renderRecipe(value.toObject(), depth + 1, &nested)) return false;
            arguments.append(nested);
        }
    }
    const auto text = translated(*entry);
    QString ignored;
    if (arguments.size() != entry->arguments || !templatePattern(text, entry->arguments, &ignored)) return false;
    QString result;
    qsizetype position = 0;
    auto matches = placeholderExpression().globalMatch(text);
    while (matches.hasNext()) {
        const auto match = matches.next();
        result += text.mid(position, match.capturedStart() - position);
        result += arguments.at(match.captured(1).toInt() - 1);
        if (result.size() > MaximumText) return false;
        position = match.capturedEnd();
    }
    result += text.mid(position);
    if (result.size() > MaximumText) return false;
    *rendered = std::move(result);
    return true;
}

QJsonValue replaceLeaf(QJsonValue value, const QStringList& parts, int offset, const QString& text)
{
    if (offset == parts.size()) return text;
    if (value.isObject()) {
        auto object = value.toObject();
        object.insert(parts[offset], replaceLeaf(object.value(parts[offset]), parts, offset + 1, text));
        return object;
    }
    auto array = value.toArray();
    int index = 0;
    if (!arrayIndex(parts[offset], array.size(), &index)) return value;
    array[index] = replaceLeaf(array.at(index), parts, offset + 1, text);
    return array;
}

QStringList candidatePaths(const QJsonObject& presentation)
{
    QStringList paths{
        QStringLiteral("properties.activeRouteSummary"), QStringLiteral("properties.activeProtocolName"),
        QStringLiteral("properties.standbyRouteSummary"), QStringLiteral("properties.connectionProgress"),
        QStringLiteral("properties.startUnavailableReason"), QStringLiteral("properties.homeActionError"),
        QStringLiteral("properties.protectionRecoveryMessage"), QStringLiteral("models.devicesController.message"),
        QStringLiteral("models.localNetworkController.message"),
    };
    const auto properties = presentation.value(QStringLiteral("properties")).toObject();
    const auto messages = properties.value(QStringLiteral("unavailableProtocolMessages")).toArray();
    for (int index = 0; index < messages.size() && index < 512; ++index)
        paths.append(QStringLiteral("properties.unavailableProtocolMessages.%1").arg(index));
#if defined(__ANDROID__)
    const auto servers = properties.value(QStringLiteral("entryServers")).toArray();
    for (int index = 0; index < servers.size() && index < 512; ++index)
        paths.append(QStringLiteral("properties.entryServers.%1.city").arg(index));
    const auto exits = properties.value(QStringLiteral("exits")).toObject().value(QStringLiteral("options")).toArray();
    for (int index = 0; index < exits.size() && index < 512; ++index)
        paths.append(QStringLiteral("properties.exits.options.%1.label").arg(index));
#endif
    return paths;
}

} // namespace

QJsonObject attachPresentationTranslations(const QJsonObject& validatedPresentation)
{
    QJsonObject result = validatedPresentation;
    result.remove(QStringLiteral("translations"));
    QJsonObject recipes;
    for (const auto& path : candidatePaths(result)) {
        const auto leaf = leafValue(result, path);
        if (!leaf.isString()) continue;
        QJsonObject recipe;
        if (matchRecipe(leaf.toString(), pathRole(path), 1, &recipe)) recipes.insert(path, recipe);
    }
    QJsonObject checked;
    if (!recipes.isEmpty() && redactPresentationTranslations(recipes, result, &checked))
        result.insert(QStringLiteral("translations"), checked);
    return result;
}

bool redactPresentationTranslations(const QJsonObject& rawRecipes,
    const QJsonObject& validatedPresentation, QJsonObject* recipes)
{
    if (!recipes) return false;
    *recipes = {};
    if (rawRecipes.size() > MaximumRecipes ||
        QJsonDocument(rawRecipes).toJson(QJsonDocument::Compact).size() > MaximumRecipeBytes) return false;
    QJsonObject checked;
    int nodes = 0;
    for (auto it = rawRecipes.begin(); it != rawRecipes.end(); ++it) {
        if (it.key().size() > 192) return false;
        const auto role = pathRole(it.key());
        const auto leaf = leafValue(validatedPresentation, it.key());
        if (!role || !leaf.isString() || leaf.toString().size() > MaximumText || !it.value().isObject()) return false;
        QJsonObject recipe;
        if (!validateRecipe(it.value().toObject(), role, leaf.toString(), 1, &nodes, &recipe)) return false;
        checked.insert(it.key(), recipe);
    }
    *recipes = std::move(checked);
    return true;
}

QJsonObject renderPresentationTranslations(const QJsonObject& validatedPresentation)
{
    QJsonObject result = validatedPresentation;
    if (!result.contains(QStringLiteral("translations"))) return result;
    QJsonObject recipes;
    if (!result.value(QStringLiteral("translations")).isObject() ||
        !redactPresentationTranslations(result.value(QStringLiteral("translations")).toObject(), result, &recipes)) {
        result.remove(QStringLiteral("translations"));
        return result;
    }
    for (auto it = recipes.begin(); it != recipes.end(); ++it) {
        QString text;
        if (renderRecipe(it.value().toObject(), 1, &text))
            result = replaceLeaf(result, it.key().split(u'.'), 0, text).toObject();
    }
    return result;
}

} // namespace devour::control
