pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

Page {
    id: page

    required property RouteSettings routeSettings
    readonly property var controller: routeSettings.applicationController
    readonly property var keyPool: controller && controller.keyPool ? controller.keyPool : null
    signal entriesRequested()
    signal exitsRequested()
    signal savedRequested()

    readonly property var rows: {
        const all = []
        for (const entry of routeSettings.entryServers) {
            all.push({ kind: "entry", code: entry.code, name: entry.displayName || entry.code,
                detail: [entry.city || "", (entry.protocols || []).join(", ")].filter(Boolean).join(" · ") })
        }
        for (const exit of (routeSettings.deviceExits.options || [])) {
            const country = controller.countryName(exit.region)
            all.push({ kind: "exit", code: exit.code, name: exit.label || country || exit.code,
                detail: exit.locked ? qsTr("Outside your plan") : country })
        }
        if (!routeSettings.exitChoiceAvailable && routeSettings.profileExitRegion.length > 0) {
            const region = routeSettings.profileExitRegion
            all.push({ kind: "exit", code: region, name: controller.countryName(region) || region,
                detail: qsTr("Region from your profile") })
        }
        const saved = new Map()
        for (const key of (keyPool ? keyPool.keys : [])) {
            const group = saved.get(key.serverId) || { name: key.serverLabel, count: 0 }
            ++group.count
            saved.set(key.serverId, group)
        }
        for (const group of saved.values())
            all.push({ kind: "saved", code: "", name: group.name, detail: qsTr("%n saved key(s)", "", group.count) })
        const query = search.text.trim().toLowerCase()
        return all.filter(row => [row.name, row.code, row.detail].join(" ").toLowerCase().includes(query))
    }

    function section(kind) {
        switch (kind) {
        case "entry": return qsTr("Entry points")
        case "exit": return qsTr("Exit points")
        default: return qsTr("Saved servers")
        }
    }

    function openSection(kind) {
        switch (kind) {
        case "entry": entriesRequested(); break
        case "exit": exitsRequested(); break
        default: savedRequested(); break
        }
    }

    background: Rectangle { color: Theme.background }
    header: PageHeader {
        title: qsTr("Servers")
        subtitle: qsTr("Subscription and saved servers")
        backVisible: false
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.spacingLarge
        RowLayout {
            Layout.fillWidth: true

            AppButton {
                objectName: "serverDirectoryEntries"
                Layout.fillWidth: true
                text: qsTr("Entries")
                Accessible.name: page.section("entry")
                onClicked: page.entriesRequested()
            }
            AppButton {
                objectName: "serverDirectoryExits"
                Layout.fillWidth: true
                text: qsTr("Exits")
                Accessible.name: page.section("exit")
                onClicked: page.exitsRequested()
            }
            AppButton {
                objectName: "serverDirectorySaved"
                Layout.fillWidth: true
                text: qsTr("Saved")
                Accessible.name: page.section("saved")
                onClicked: page.savedRequested()
            }
        }
        TextField {
            id: search
            objectName: "serverDirectorySearch"
            Layout.fillWidth: true
            placeholderText: qsTr("Find a server")
            Accessible.name: placeholderText
        }
        Label {
            Layout.fillWidth: true
            visible: page.rows.length === 0
            text: search.text.trim().length > 0 ? qsTr("No matching servers") : qsTr("No servers available for this device yet")
            color: Theme.textSecondary
            wrapMode: Text.WordWrap
        }
        ListView {
            objectName: "serverDirectoryList"
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            model: page.rows
            delegate: ColumnLayout {
                id: serverRow
                required property var modelData
                required property int index
                width: ListView.view.width
                Label {
                    visible: serverRow.index === 0 || (page.rows[serverRow.index - 1]
                        && page.rows[serverRow.index - 1].kind !== serverRow.modelData.kind)
                    topPadding: Theme.spacingSmall
                    text: page.section(serverRow.modelData.kind)
                    color: Theme.textSecondary
                    font.bold: true
                }
                NavigationRow {
                    Layout.fillWidth: true
                    iconName: serverRow.modelData.kind === "exit" ? "pin" : "servers"
                    text: serverRow.modelData.name
                    value: [serverRow.modelData.code, serverRow.modelData.detail].filter(Boolean).join(" · ")
                    onClicked: page.openSection(serverRow.modelData.kind)
                }
            }
        }
    }
}
