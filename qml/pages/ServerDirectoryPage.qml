pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

Page {
    id: page

    required property RouteSettings routeSettings
    readonly property var controller: routeSettings.applicationController
    signal entriesRequested()
    signal exitsRequested()

    readonly property var servers: {
        const all = []
        for (const entry of routeSettings.entryServers) {
            const countryCode = entry.countryCode || ""
            all.push({ kind: "entry", code: entry.code, name: entry.displayName || entry.code,
                countryCode, country: page.countryName(countryCode), city: entry.city || "",
                detail: (entry.protocols || []).join(", "), pingHost: entry.pingHost || "" })
        }
        const exits = routeSettings.deviceExits.options || []
        for (const exit of exits) {
            const countryCode = exit.region || ""
            const country = page.countryName(countryCode)
            all.push({ kind: "exit", code: exit.code, name: exit.label || country || exit.code,
                countryCode, country, city: "", detail: exit.locked ? qsTr("Outside your plan") : "",
                pingHost: exit.pingHost || "" })
        }
        if (exits.length === 0 && routeSettings.profileExitRegion.length > 0) {
            const region = routeSettings.profileExitRegion
            const country = page.countryName(region)
            all.push({ kind: "exit", code: region, name: country || region,
                countryCode: region, country, city: "", detail: qsTr("Region from your profile"), pingHost: "" })
        }
        return all
    }

    readonly property var rows: {
        const query = fold(search.text).trim()
        if (query.length === 0) return servers
        const terms = query.split(/\s+/)
        return servers.filter(row => {
            const text = fold([row.name, row.code, row.countryCode, row.country, row.city, row.detail].join(" "))
            return terms.every(term => text.includes(term))
        })
    }

    readonly property var pingHosts: [...new Set(rows.map(row => row.pingHost).filter(Boolean))]

    function fold(text) {
        return text.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase()
    }

    function countryName(code) {
        void controller.translationRevision
        return code.length > 0 ? controller.countryName(code) : ""
    }

    function section(kind) {
        return kind === "exit" ? qsTr("Exit points") : qsTr("Entry points")
    }

    function openSection(kind) {
        if (kind === "exit") exitsRequested()
        else entriesRequested()
    }

    function formatPing(milliseconds) {
        if (milliseconds === undefined) return ""
        return milliseconds < 0 ? qsTr("No ping reply") : qsTr("%1 ms").arg(milliseconds)
    }

    ServerPing { id: probe }

    background: Rectangle { color: Theme.background }
    header: PageHeader {
        title: qsTr("Servers")
        backVisible: false
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.spacingLarge
        spacing: Theme.spacingMedium
        RowLayout {
            Layout.fillWidth: true

            AppSearchField {
                id: search
                objectName: "serverDirectorySearch"
                Layout.fillWidth: true
                placeholderText: qsTr("Search by name or location")
            }
            AppButton {
                objectName: "serverDirectoryPing"
                visible: probe.available
                enabled: !probe.running && page.pingHosts.length > 0
                text: probe.running ? qsTr("Pinging…") : qsTr("Test ping")
                onClicked: probe.measure(page.pingHosts)
            }
        }
        RowLayout {
            Layout.fillWidth: true

            AppButton {
                objectName: "serverDirectoryEntries"
                Layout.fillWidth: true
                text: page.section("entry")
                onClicked: page.entriesRequested()
            }
            AppButton {
                objectName: "serverDirectoryExits"
                Layout.fillWidth: true
                text: page.section("exit")
                onClicked: page.exitsRequested()
            }
        }
        Label {
            objectName: "serverDirectoryEmptyState"
            Layout.fillWidth: true
            visible: page.rows.length === 0
            text: search.text.trim().length > 0 ? qsTr("No matching servers") : qsTr("No servers available for this device yet")
            color: Theme.textSecondary
            wrapMode: Text.WordWrap
        }
        Label {
            Layout.fillWidth: true
            visible: probe.available && page.rows.length > 0 && page.pingHosts.length === 0
            text: qsTr("Ping is unavailable for these servers.")
            color: Theme.textSecondary
            wrapMode: Text.WordWrap
        }
        ListView {
            id: list
            objectName: "serverDirectoryList"
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            model: page.rows
            section.property: "kind"
            section.delegate: Label {
                required property string section
                width: list.width
                topPadding: Theme.spacingMedium
                bottomPadding: Theme.spacingTiny
                leftPadding: Theme.spacingLarge
                text: page.section(section)
                color: Theme.textSecondary
                font.bold: true
            }

            delegate: NavigationRow {
                required property var modelData
                width: list.width
                iconName: modelData.kind === "exit" ? "pin" : "servers"
                flagSource: modelData.countryCode.length > 0 ? page.controller.flagSource(modelData.countryCode) : ""
                text: modelData.name
                value: [...new Set([modelData.city, modelData.country, modelData.code, modelData.detail])]
                    .filter(detail => detail.length > 0 && detail !== modelData.name).join(" · ")
                trailingText: page.formatPing(probe.results[modelData.pingHost])
                onClicked: page.openSection(modelData.kind)
            }
        }
    }
}
