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
            const excluded = routeSettings.entryMode === "pool" && !routeSettings.poolCodes.includes(entry.code)
            const protocols = entry.protocols || []
            all.push({ kind: "entry", code: entry.code, name: entry.displayName || entry.code,
                countryCode, country: page.countryName(countryCode), city: entry.city || "",
                protocols, detail: protocols.join(", "), pingHost: entry.pingHost || "", excluded })
        }
        const exits = routeSettings.deviceExits.options || []
        for (const exit of exits) {
            const countryCode = exit.region || ""
            const country = page.countryName(countryCode)
            all.push({ kind: "exit", code: exit.code, name: exit.label || country || exit.code,
                countryCode, country, city: "", detail: exit.locked ? qsTr("Outside your plan") : "",
                entryPings: exit.locked ? [] : exit.entryPings || [] })
        }
        if (exits.length === 0 && routeSettings.profileExitRegion.length > 0) {
            const region = routeSettings.profileExitRegion
            const country = page.countryName(region)
            all.push({ kind: "exit", code: region, name: country || region,
                countryCode: region, country, city: "", detail: qsTr("Region from your profile") })
        }
        return all
    }

    readonly property string kindFilter: serverType.currentValue || ""
    readonly property bool filtering: kindFilter.length > 0 || search.terms.length > 0
    readonly property var rows: {
        const matches = filtering ? servers.filter(row =>
            (!kindFilter || row.kind === kindFilter)
            && search.matches([row.name, row.code, row.countryCode, row.country, row.city, row.detail])) : servers
        if (!fastestFirst.checked) return matches

        // Compute the displayed ping once per row. Entry and exit measurements
        // describe different legs of the route, so keep the two sections intact.
        const ranked = matches.map((row, index) => ({ row, index, ping: page.sortPing(row) }))
        ranked.sort((a, b) => {
            if (a.row.kind !== b.row.kind) return a.row.kind === "entry" ? -1 : 1
            return a.ping === b.ping ? a.index - b.index : a.ping - b.ping
        })
        return ranked.map(item => item.row)
    }

    readonly property var eligibleEntries: servers.filter(row => row.kind === "entry" && !row.excluded
        && (routeSettings.entryMode !== "server" || row.code === routeSettings.serverCode)
        && (!routeSettings.selectedProtocolCatalogCode || row.protocols.includes(routeSettings.selectedProtocolCatalogCode)))
    readonly property var pingHostByEntryCode: {
        const hosts = Object.create(null)
        for (const entry of eligibleEntries) {
            if (hosts[entry.code] === undefined) hosts[entry.code] = entry.pingHost
        }
        return hosts
    }
    readonly property var pingHosts: [...new Set(eligibleEntries.map(row => row.pingHost).filter(Boolean))].sort()
    readonly property string pingTargetKey: pingHosts.join("\n")
    property var pingResults: ({})
    property var pingMeasuredAt: ({})
    readonly property int pingInterval: 120000
    readonly property bool pingVisible: visible && Window.window !== null && Window.window.visible
        && Window.window.visibility !== Window.Minimized

    onPingTargetKeyChanged: schedulePing()
    onPingVisibleChanged: schedulePing()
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
        if (!Number.isFinite(milliseconds)) return "—"
        return milliseconds < 0 ? qsTr("No ping reply") : qsTr("%1 ms").arg(milliseconds)
    }

    function entryPingAvailable(row) {
        return probe.available && !!row.pingHost && pingHostByEntryCode[row.code] === row.pingHost
    }

    function sortPing(row) {
        const milliseconds = row.kind === "exit" ? exitMeasurement(row.entryPings || [])?.rttMs
            : entryPingAvailable(row) ? pingResults[row.pingHost] : undefined
        return Number.isFinite(milliseconds) && milliseconds >= 0 ? milliseconds : Infinity
    }

    function pingLabel(host) {
        if (!probe.available || host.length === 0) return formatPing(undefined)
        const milliseconds = pingResults[host]
        if (milliseconds === undefined && (probe.running || pingDelay.running)) return qsTr("Pinging…")
        return formatPing(milliseconds)
    }

    function exitMeasurement(samples) {
        let best
        let lowest = Infinity
        for (const sample of samples) {
            const host = pingHostByEntryCode[sample.entry]
            const rtt = host === undefined ? undefined : pingResults[host]
            if (Number.isFinite(rtt) && rtt >= 0 &&
                (rtt < lowest || (rtt === lowest && sample.entry < best.entry))) {
                best = sample
                lowest = rtt
            }
        }
        return best
    }

    function schedulePing() {
        pingDelay.stop()
        if (!pingVisible || !probe.available || probe.running || pingHosts.length === 0) return
        const oldest = Math.min(...pingHosts.map(host => pingMeasuredAt[host] || 0))
        pingDelay.interval = Math.max(200, oldest + pingInterval - Date.now())
        pingDelay.start()
    }

    Timer {
        id: pingDelay
        onTriggered: {
            if (!page.pingVisible || probe.running) return
            const due = Date.now() - page.pingInterval
            // ServerPing limits each request to 64 targets. Continue in batches.
            const batch = page.pingHosts.filter(host => (page.pingMeasuredAt[host] || 0) <= due).slice(0, 64)
            if (batch.length > 0) probe.measure(batch)
            else page.schedulePing()
        }
    }

    ServerPing {
        id: probe
        objectName: "serverDirectoryProbe"
        onRunningChanged: {
            if (running) return
            const now = Date.now()
            const measuredAt = Object.assign({}, page.pingMeasuredAt)
            for (const host of Object.keys(results)) measuredAt[host] = now
            page.pingMeasuredAt = measuredAt
            page.pingResults = Object.assign({}, page.pingResults, results)
            page.schedulePing()
        }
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
        GridLayout {
            Layout.fillWidth: true
            columnSpacing: Theme.spacingMedium
            rowSpacing: Theme.spacingTiny
            columns: width >= serverType.implicitWidth + columnSpacing + fastestFirst.implicitWidth ? 2 : 1

            AppComboBox {
                id: serverType
                objectName: "serverDirectoryType"
                Layout.fillWidth: true
                Accessible.name: qsTr("Server type")
                textRole: "label"
                valueRole: "kind"
                model: [
                    { kind: "", label: qsTr("All servers") },
                    { kind: "entry", label: qsTr("Entries only") },
                    { kind: "exit", label: qsTr("Exits only") }
                ]
            }
            AppSwitch {
                id: fastestFirst
                objectName: "serverDirectoryFastest"
                Layout.minimumHeight: Theme.controlHeight
                text: qsTr("Fastest first")
                Accessible.name: text
                Accessible.description: qsTr("Sort each group by ping")
                ToolTip.visible: Theme.hoverTooltipsEnabled && hovered
                ToolTip.text: Accessible.description
                ToolTip.delay: 400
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
            text: page.filtering ? qsTr("No matching servers") : qsTr("No servers available for this device yet")
            color: Theme.textSecondary
            wrapMode: Text.WordWrap
        }
        AppButton {
            objectName: "serverDirectoryClearFilters"
            Layout.fillWidth: true
            visible: page.rows.length === 0 && page.filtering
            text: qsTr("Clear filters")
            onClicked: {
                serverType.currentIndex = 0
                search.clear()
                search.forceActiveFocus()
            }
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
                readonly property var measurement: modelData.kind === "exit"
                    ? page.exitMeasurement(modelData.entryPings || []) : undefined
                readonly property bool pingUnavailable: modelData.kind === "entry"
                    ? !page.entryPingAvailable(modelData)
                    : measurement === undefined
                readonly property string routeDetail: modelData.excluded ? qsTr("Excluded from pool")
                    : measurement ? qsTr("Via %1").arg(page.routeSettings.serverLabel(measurement.entry)) : ""
                width: list.width
                opacity: modelData.excluded ? 0.62 : 1
                iconName: modelData.kind === "exit" ? "pin" : "servers"
                flagSource: modelData.countryCode.length > 0 ? page.controller.flagSource(modelData.countryCode) : ""
                text: modelData.name
                value: [...new Set([modelData.city, modelData.country, modelData.code, modelData.detail, routeDetail])]
                    .filter(detail => detail.length > 0 && detail !== modelData.name).join(" · ")
                trailingText: modelData.kind === "entry" && !pingUnavailable ? page.pingLabel(modelData.pingHost)
                    : page.formatPing(measurement?.rttMs)
                Accessible.description: modelData.excluded ? routeDetail
                    : pingUnavailable ? qsTr("Ping is unavailable for these servers.") : ""
                ToolTip.visible: hovered && pingUnavailable
                ToolTip.text: Accessible.description
                onClicked: page.openSection(modelData.kind)
            }
        }
    }
}
