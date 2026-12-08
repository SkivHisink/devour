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
        if (search.terms.length === 0) return servers
        return servers.filter(row => search.matches([row.name, row.code, row.countryCode, row.country, row.city, row.detail]))
    }

    readonly property var pingHosts: [...new Set(servers.map(row => row.pingHost).filter(Boolean))].sort()
    readonly property string pingTargetKey: pingHosts.join("\n")
    property string pingCycleKey: ""
    property var pendingPingHosts: []
    property var pingResults: ({})
    property double lastPingTime: 0

    onPingTargetKeyChanged: schedulePing()
    onVisibleChanged: {
        if (visible) schedulePing()
        else pingDelay.stop()
    }
    Component.onCompleted: schedulePing()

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
        if (milliseconds === undefined) return "—"
        return milliseconds < 0 ? qsTr("No ping reply") : qsTr("%1 ms").arg(milliseconds)
    }

    function pingLabel(host) {
        if (!probe.available || host.length === 0) return formatPing(undefined)
        const milliseconds = pingCycleKey === pingTargetKey ? pingResults[host] : undefined
        if (milliseconds === undefined && (probe.running || pingDelay.running)) return qsTr("Pinging…")
        return formatPing(milliseconds)
    }

    function schedulePing() {
        if (!visible || !probe.available || probe.running || pingHosts.length === 0) return
        if (pingCycleKey !== pingTargetKey || pendingPingHosts.length > 0 || Date.now() - lastPingTime >= 60000)
            pingDelay.restart()
    }

    Timer {
        id: pingDelay
        interval: 200
        onTriggered: {
            if (!page.visible || probe.running || page.pingHosts.length === 0) return
            const now = Date.now()
            if (page.pingCycleKey !== page.pingTargetKey || page.pendingPingHosts.length === 0
                    || now - page.lastPingTime >= 60000) {
                page.pingCycleKey = page.pingTargetKey
                page.pendingPingHosts = page.pingHosts
                page.pingResults = ({})
            }
            // ServerPing limits each request to 64 targets. Continue in batches.
            const batch = page.pendingPingHosts.slice(0, 64)
            page.pendingPingHosts = page.pendingPingHosts.slice(batch.length)
            page.lastPingTime = now
            probe.measure(batch)
        }
    }

    ServerPing {
        id: probe
        objectName: "serverDirectoryProbe"
        onResultsChanged: page.pingResults = Object.assign({}, page.pingResults, results)
        onRunningChanged: if (!running) page.schedulePing()
    }

    background: Rectangle { color: Theme.background }
    header: PageHeader {
        title: qsTr("Servers")
        backVisible: false
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.spacingLarge
        spacing: Theme.spacingMedium
        AppSearchField {
            id: search
            objectName: "serverDirectorySearch"
            Layout.fillWidth: true
            placeholderText: qsTr("Search by name or location")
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
            text: search.terms.length > 0 ? qsTr("No matching servers") : qsTr("No servers available for this device yet")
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
                readonly property bool pingUnavailable: !probe.available || modelData.pingHost.length === 0
                width: list.width
                iconName: modelData.kind === "exit" ? "pin" : "servers"
                flagSource: modelData.countryCode.length > 0 ? page.controller.flagSource(modelData.countryCode) : ""
                text: modelData.name
                value: [...new Set([modelData.city, modelData.country, modelData.code, modelData.detail])]
                    .filter(detail => detail.length > 0 && detail !== modelData.name).join(" · ")
                trailingText: page.pingLabel(modelData.pingHost)
                Accessible.description: pingUnavailable ? qsTr("Ping is unavailable for these servers.") : ""
                ToolTip.visible: hovered && pingUnavailable
                ToolTip.text: Accessible.description
                onClicked: page.openSection(modelData.kind)
            }
        }
    }
}
