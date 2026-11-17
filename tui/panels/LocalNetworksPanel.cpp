#include "tui/TuiTheme.h"
#include "tui/panels/Panels.h"
#include <QJsonArray>
namespace devour::tui {
QStringList localNetworksLines(const control::ClientSnapshot& snapshot, const QJsonObject& rooms, const QJsonObject& lan) {
    QStringList rows{translated("Physical LAN")};
    auto available = [](const QJsonObject& value) {
        return value.contains("available") ? translated(value.value("available").toBool() ? "Available" : "unknown") : translated("unknown");
    };
    rows << available(lan) + " / " + terminalText(lan.value("reason").toString("physical_lan_backend_absent"))
         << "/lan allow  /lan deny" << "" << translated("Rooms");
    rows << translated("Source") + ": " + terminalText(rooms.value("source").toString("unknown")) + " [" + terminalText(rooms.value("source_binding").toString()) + "]";
    rows << available(rooms);
    if (rooms.value("routes_pending").toBool()) rows << "[!] routes_pending";
    if (rooms.value("routes_expired").toBool()) rows << "[!] routes_expired";
    for (const auto& item : rooms.value("items").toArray()) {
        if (rows.size() >= 512) break;
        const auto room=item.toObject();
        rows << QString(room.value("active").toBool() ? "> " : "  ") + terminalText(room.value("id").toString(),48) + " " + terminalText(room.value("label").toString(),96);
    }
    rows << "/local-networks join  /local-networks refresh"
         << "/local-networks create LABEL  /local-networks leave ID"
         << "/local-networks activate ID --active  /local-networks rename ID LABEL"
         << "" << translated("Auxiliary tunnel");
    const auto properties = snapshot.presentation.value("properties").toObject();
    rows << terminalText(properties.value("openVpnLanState").toString("unknown"))
         << "/local-networks aux-connect --profile-path PATH --routes ROUTES"
         << "/local-networks aux-stop  /local-networks aux-release";
    return rows;
}
}
