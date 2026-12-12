pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// "Where does my traffic go" (ROADMAP 18): the engine's decisions for recent
// connections. Kept in memory on this device only; off by default.
Page {
    id: page
    required property var applicationController
    property var routingRules: null
    readonly property bool available: Boolean(routingRules) && routingRules.journalAvailable === true
    property string filter: "all"
    property alias search: searchField.text
    // A run of consecutive connections to the same target with the same
    // protocol, engine, decision and rule is shown once with a count. Only
    // neighbours merge: A, B, B, C, A shows as A, 2×B, C, A. Off shows every record.
    property bool groupRepeats: true
    // Runs the user opened to see each record, by the key of their oldest
    // record: new records join a run at its newest end, so the key holds.
    property var expandedGroups: ({})
    property string actionError: ""
    signal backRequested()

    // off | not-connected | recording | unavailable. An older service has no
    // state: derive it from the switch and the poll error.
    readonly property string journalStatus: {
        if (!available || !routingRules.journalEnabled) return "off"
        if (typeof routingRules.journalState === "string" && routingRules.journalState.length > 0)
            return routingRules.journalState
        return routingRules.journalError.length > 0 ? "not-connected" : "recording"
    }

    // The service is polled every few seconds and every poll hands over a new
    // list. Scrolling or opening a menu holds the rows temporarily. An explicit
    // pause lasts until the user resumes, even when a filter returns to the top.
    readonly property var liveJournal: available && routingRules.journalEnabled ? routingRules.journal : []
    property var shownJournal: []
    property bool viewPaused: false
    readonly property bool followingJournal: !viewPaused && list.atYBeginning && !list.moving && !rowMenu.visible
    // New records above the top shown record, using the same filter as the view.
    readonly property int newJournalRows: {
        const live = liveJournal
        const top = shownJournal.length > 0 ? journalKey(shownJournal[0]) : null
        let pending = 0
        while (pending < live.length && journalKey(live[pending]) !== top) ++pending
        if (pending === 0) return 0
        let count = 0
        for (const row of groupRepeats ? grouped(live) : live) {
            const size = row.count || 1
            if (rowMatches(row)) count += Math.min(size, pending)
            pending -= size
            if (pending <= 0) break
        }
        return count
    }
    onLiveJournalChanged: {
        if (liveJournal.length === 0) resetJournalView()
        if (followingJournal || liveJournal.length === 0) syncJournal()
        else if (viewPaused) {
            // A pause cannot extend the controller's retention period. Keep
            // the list model untouched until a displayed record really expires.
            const retained = new Set(liveJournal.map(row => journalKey(row)))
            const kept = shownJournal.filter(row => retained.has(journalKey(row)))
            if (kept.length !== shownJournal.length) {
                closeRowMenu()
                shownJournal = kept
            }
        }
    }
    onFollowingJournalChanged: if (followingJournal) syncJournal()
    onRoutingRulesChanged: {
        if (viewPaused || (shownJournal && shownJournal.length > 0)) {
            resetJournalView()
            shownJournal = liveJournal.slice()
        }
    }

    function closeRowMenu() {
        if (rowMenu && rowMenu.row) {
            rowMenu.row = null
            rowMenu.close()
        }
    }
    function resetJournalView() {
        closeRowMenu()
        expandedGroups = ({})
        viewPaused = false
    }

    function journalKey(row) {
        return row.sequence !== undefined ? String(row.sequence) + "|" + String(row.unixMilliseconds || "")
            : [row.time, row.network, row.destination, row.app, row.outbound].join("|")
    }
    function syncJournal() {
        const live = liveJournal
        const shown = shownJournal
        // Same rows: keep the model, so the view is not rebuilt for nothing.
        if (live.length === shown.length && (live.length === 0
                || (journalKey(live[0]) === journalKey(shown[0])
                    && journalKey(live[live.length - 1]) === journalKey(shown[shown.length - 1]))))
            return
        shownJournal = live.slice()
    }
    function showNewRows() {
        shownJournal = liveJournal.slice()
        viewPaused = false
        list.positionViewAtBeginning()
    }

    function rowMatches(row) {
        if (filter === "proxy" && row.outbound !== "proxy") return false
        if (filter === "direct" && row.outbound !== "direct") return false
        if (filter === "block" && row.outbound !== "block") return false
        const needle = search.trim().toLowerCase()
        if (needle.length === 0 || row.target.toLowerCase().includes(needle)) return true
        return (row.members || [row]).some(member => member.destination.toLowerCase().includes(needle)
            || String(member.app || "").toLowerCase().includes(needle))
    }
    // No app in the key: several apps may reach one address in a run, and
    // the opened run shows which app made each connection.
    function groupKey(row) {
        return [row.target, row.network, row.engine, row.outbound, row.rule].join("|")
    }
    // Merges a row only into the group right before it, so the order of the
    // journal is kept and a repeat after other traffic stays a separate row.
    function grouped(list) {
        const groups = []
        let lastKey = null
        for (const row of list) {
            const key = groupKey(row)
            const app = String(row.app || "")
            if (groups.length > 0 && key === lastKey) {
                const group = groups[groups.length - 1]
                group.count += 1
                group.oldestTime = row.time
                group.groupId = journalKey(row)
                group.members.push(row)
                if (group.apps.indexOf(app) < 0) group.apps.push(app)
            } else {
                groups.push(Object.assign({}, row, {count: 1, oldestTime: row.time, groupId: journalKey(row),
                                                    members: [row], apps: [app]}))
                lastKey = key
            }
        }
        return groups
    }
    function isExpanded(row) {
        return (row.count || 1) > 1 && expandedGroups[row.groupId] === true
    }
    function toggleGroup(row) {
        if ((row.count || 1) < 2) return
        const next = Object.assign({}, expandedGroups)
        if (next[row.groupId]) delete next[row.groupId]
        else next[row.groupId] = true
        expandedGroups = next
    }
    // Group before filtering: rows hidden by the filter still separate runs.
    readonly property var rows: {
        if (!available) return []
        return groupRepeats ? grouped(shownJournal).filter(row => rowMatches(row))
                            : shownJournal.filter(row => rowMatches(row))
    }

    function pathLabel(outbound) {
        if (outbound === "tunnel-ingress") return qsTr("Tunnel ingress")
        return outbound === "direct" ? qsTr("Direct") : outbound === "block" ? qsTr("Blocked") : qsTr("Via VPN")
    }
    function pathColor(outbound) {
        return outbound === "direct" ? Theme.warning : outbound === "block" ? Theme.danger : Theme.primary
    }
    function ruleLabel(rule) {
        if (rule === "engine-managed") return qsTr("Engine decision unavailable")
        if (rule === "final") return qsTr("default action")
        if (rule === "dns") return qsTr("DNS always via VPN")
        if (rule === "tunnel") return qsTr("all traffic via VPN")
        if (rule === "split") return qsTr("split tunneling")
        if (rule === "killswitch") return qsTr("kill switch")
        if (rule === "default") return qsTr("no rule")
        if (/^u[0-9]+$/.test(rule)) return qsTr("rule %1").arg(rule.substring(1))
        return rule
    }
    function engineLabel(engine) {
        if (engine === "xray") return "Xray"
        if (engine === "wireguard") return "WireGuard"
        if (engine === "amneziawg") return "AmneziaWG"
        if (engine === "hysteria2") return "Hysteria2"
        if (engine === "openvpn") return "OpenVPN"
        return ""
    }
    // What a rule made from this row matches: the same reduction as
    // RoutingRulesController::targetMatcherText (no port, no IPv6 brackets).
    function ruleTarget(target) {
        let value = String(target || "").trim()
        if (value.startsWith("[")) {
            const close = value.indexOf("]")
            return close > 1 ? value.substring(1, close) : ""
        }
        if (value.split(":").length === 2) value = value.substring(0, value.indexOf(":"))
        return value
    }
    function isAddressTarget(value) {
        return /^[0-9]{1,3}(\.[0-9]{1,3}){3}(\/[0-9]+)?$/.test(value) || value.indexOf(":") >= 0
    }
    function openRowMenu(item, row, x, y) {
        if (!available) return
        rowMenu.row = row
        rowMenu.popup(item, x, y)
    }
    function detailLine(row, showAddress = false) {
        const parts = [row.count > 1 && row.oldestTime && row.oldestTime !== row.time
            ? row.oldestTime + "–" + row.time : row.time, row.network]
        const apps = (row.apps !== undefined ? row.apps : [String(row.app || "")]).filter(app => app.length > 0)
        if (apps.length > 0)
            parts.push(apps.length > 2 ? apps.slice(0, 2).join(", ") + " +" + (apps.length - 2) : apps.join(", "))
        if (showAddress || row.domain.length > 0) parts.push(row.destination)
        parts.push(ruleLabel(row.rule))
        const engine = engineLabel(row.engine)
        if (engine.length > 0) parts.push(engine)
        return parts.join("  ")
    }
    readonly property string emptyText: {
        if (journalStatus === "off") return qsTr("Turn the journal on to see where new connections go.")
        if (journalStatus === "not-connected") return qsTr("Connect the VPN: the journal records connections while it is on.")
        if (journalStatus === "unavailable") return qsTr("The journal could not start on this device.")
        if (viewPaused && shownJournal.length === 0) return qsTr("View paused. Recording continues.")
        if (search.trim().length > 0 || filter !== "all") return qsTr("Nothing matches the filter")
        return qsTr("Recording. New connections appear here within a few seconds.")
    }

    Component.onCompleted: {
        shownJournal = liveJournal.slice()
        if (available) routingRules.setJournalActive(true)
    }
    Component.onDestruction: if (available) routingRules.setJournalActive(false)

    background: Rectangle { color: Theme.background }
    header: PageHeader {
        title: qsTr("Traffic journal")
        subtitle: qsTr("Where each connection went and which rule decided it")
        onBackClicked: page.backRequested()
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: Theme.spacingSmall

        Label {
            Layout.fillWidth: true
            Layout.margins: Theme.spacingLarge
            visible: !page.available
            text: qsTr("The traffic journal is not available on this platform yet.")
            color: Theme.textSecondary
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }
        ToggleRow {
            id: journalToggle
            Layout.fillWidth: true
            visible: page.available
            text: qsTr("Record the journal")
            description: qsTr("Stored only in this device's memory for 15 minutes and erased when you turn it off. Works with every protocol.")
            checked: page.available && page.routingRules.journalEnabled
            onClicked: {
                page.routingRules.setJournalEnabled(journalToggle.checked)
                journalToggle.checked = Qt.binding(function() { return page.available && page.routingRules.journalEnabled })
            }
        }
        Label {
            Layout.fillWidth: true
            Layout.leftMargin: Theme.spacingLarge
            Layout.rightMargin: Theme.spacingLarge
            objectName: "trafficJournalStateNote"
            visible: page.journalStatus === "unavailable" && page.routingRules.journalError.length > 0
            text: qsTr("Reason: %1").arg(page.routingRules.journalError)
            color: Theme.warning
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }
        RowLayout {
            Layout.fillWidth: true
            Layout.leftMargin: Theme.spacingLarge
            Layout.rightMargin: Theme.spacingLarge
            visible: page.available
            spacing: Theme.spacingTiny
            Repeater {
                model: [["all", qsTr("All")], ["proxy", qsTr("Via VPN")], ["direct", qsTr("Direct")], ["block", qsTr("Blocked")]]
                // Not flat: every filter keeps its outline, the chosen one is filled.
                delegate: AppButton {
                    required property var modelData
                    objectName: "trafficJournalFilter_" + modelData[0]
                    Layout.fillWidth: true
                    text: modelData[1]
                    highlighted: page.filter === modelData[0]
                    onClicked: page.filter = modelData[0]
                }
            }
        }
        AppSearchField {
            id: searchField
            Layout.fillWidth: true
            Layout.leftMargin: Theme.spacingLarge
            Layout.rightMargin: Theme.spacingLarge
            visible: page.available
            placeholderText: qsTr("Search: site or address")
        }
        RowLayout {
            Layout.fillWidth: true
            Layout.leftMargin: Theme.spacingLarge
            Layout.rightMargin: Theme.spacingLarge
            visible: page.available
            spacing: Theme.spacingSmall
            Label {
                Layout.fillWidth: true
                text: qsTr("Group repeated connections")
                color: Theme.textPrimary
                font.pixelSize: Theme.fontLabel
                wrapMode: Text.WordWrap
            }
            AppSwitch {
                objectName: "trafficJournalGroup"
                checked: page.groupRepeats
                Accessible.name: qsTr("Group repeated connections")
                onClicked: {
                    page.groupRepeats = checked
                    checked = Qt.binding(function() { return page.groupRepeats })
                }
            }
        }
        Label {
            Layout.fillWidth: true
            Layout.leftMargin: Theme.spacingLarge
            Layout.rightMargin: Theme.spacingLarge
            objectName: "trafficJournalActionNotice"
            text: page.actionError === "" ? "" : page.actionError === "added"
                ? (Qt.platform.os === "windows"
                    ? qsTr("Rule added at the top. It takes effect immediately.")
                    : qsTr("Rule added at the top. It applies to VLESS, VMess, Trojan and Shadowsocks after you reconnect. Hysteria 2 is unsupported."))
                : qsTr("Could not add the rule.")
            visible: text.length > 0
            color: page.actionError === "added" ? Theme.primary : Theme.danger
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }
        ListView {
            id: list
            objectName: "trafficJournalList"
            Layout.fillWidth: true
            Layout.fillHeight: true
            visible: page.available
            clip: true
            spacing: 2
            model: page.rows
            delegate: ItemDelegate {
                id: rowDelegate
                required property var modelData
                required property int index
                readonly property bool grouped: (modelData.count || 1) > 1
                readonly property bool expanded: page.isExpanded(modelData)
                objectName: "trafficJournalRow" + index
                focusPolicy: rowDelegate.grouped ? Qt.TabFocus : Qt.NoFocus
                width: list.width
                padding: Theme.spacingSmall
                leftPadding: Theme.spacingLarge
                rightPadding: Theme.spacingLarge
                background: Rectangle { color: rowDelegate.hovered ? Theme.surfaceElevated : "transparent" }
                // A left click (or Enter/Space) opens a run to show each record.
                onClicked: page.toggleGroup(modelData)
                Keys.enabled: rowDelegate.grouped
                Keys.onReturnPressed: event => { if (!event.isAutoRepeat) rowDelegate.click() }
                Keys.onEnterPressed: event => { if (!event.isAutoRepeat) rowDelegate.click() }
                contentItem: ColumnLayout {
                    spacing: 0
                    RowLayout {
                        Layout.fillWidth: true
                        Label {
                            Layout.fillWidth: true
                            text: rowDelegate.modelData.target
                            color: Theme.textPrimary
                            font.pixelSize: Theme.fontLabel
                            elide: Text.ElideRight
                        }
                        // Outlined, with a chevron: the count opens the run.
                        Rectangle {
                            objectName: "trafficJournalRowExpand"
                            visible: rowDelegate.grouped
                            implicitWidth: countRow.implicitWidth + Theme.spacingSmall * 2
                            implicitHeight: countRow.implicitHeight + 4
                            radius: height / 2
                            color: "transparent"
                            border.width: 1
                            border.color: rowDelegate.expanded || rowDelegate.visualFocus ? Theme.primary : Theme.outline
                            RowLayout {
                                id: countRow
                                anchors.centerIn: parent
                                spacing: 2
                                Label {
                                    objectName: "trafficJournalRowCount"
                                    text: "×" + (rowDelegate.modelData.count || 1)
                                    color: Theme.textSecondary
                                    font.pixelSize: Theme.fontCaption
                                    font.bold: true
                                }
                                AppIcon {
                                    implicitWidth: 14
                                    implicitHeight: 14
                                    name: "chevron"
                                    color: Theme.textSecondary
                                    rotation: rowDelegate.expanded ? 270 : 90
                                }
                            }
                        }
                        Label {
                            text: page.pathLabel(rowDelegate.modelData.outbound)
                            color: page.pathColor(rowDelegate.modelData.outbound)
                            font.pixelSize: Theme.fontCaption
                            font.bold: true
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        text: page.detailLine(rowDelegate.modelData)
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        elide: Text.ElideRight
                    }
                    // Each record of an opened run, newest first: its own time,
                    // app and address.
                    ColumnLayout {
                        objectName: "trafficJournalRowMembers"
                        Layout.fillWidth: true
                        Layout.topMargin: Theme.spacingTiny
                        Layout.leftMargin: Theme.spacingMedium
                        visible: rowDelegate.expanded
                        spacing: 2
                        Repeater {
                            model: rowDelegate.expanded ? rowDelegate.modelData.members : []
                            delegate: Label {
                                required property var modelData
                                required property int index
                                objectName: "trafficJournalRowMember" + index
                                Layout.fillWidth: true
                                text: page.detailLine(modelData, true)
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                                elide: Text.ElideRight
                            }
                        }
                    }
                }
                // Right click on desktop, long press on touch screens.
                TapHandler {
                    acceptedButtons: Qt.RightButton
                    onTapped: eventPoint => page.openRowMenu(rowDelegate, rowDelegate.modelData,
                        eventPoint.position.x, eventPoint.position.y)
                }
                onPressAndHold: page.openRowMenu(rowDelegate, rowDelegate.modelData,
                    rowDelegate.width / 2, rowDelegate.height / 2)
            }
            AppButton {
                objectName: "trafficJournalShowNew"
                // On the view itself, not its content: it does not scroll away.
                parent: list
                z: 2
                anchors.top: parent.top
                anchors.topMargin: Theme.spacingTiny
                anchors.horizontalCenter: parent.horizontalCenter
                visible: !page.viewPaused && !list.atYBeginning && page.newJournalRows > 0
                highlighted: true
                text: qsTr("Show new connections: %1").arg(page.newJournalRows)
                onClicked: page.showNewRows()
            }
            Label {
                objectName: "trafficJournalEmpty"
                anchors.centerIn: parent
                width: list.width - 2 * Theme.spacingLarge
                visible: list.count === 0
                text: page.emptyText
                color: page.journalStatus === "unavailable" ? Theme.warning : Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.WordWrap
            }
        }
        GridLayout {
            Layout.fillWidth: true
            Layout.margins: Theme.spacingLarge
            visible: page.available
            rowSpacing: Theme.spacingSmall
            columnSpacing: Theme.spacingSmall
            columns: width >= pauseView.implicitWidth + columnSpacing + clearList.implicitWidth ? 2 : 1
            AppButton {
                id: pauseView
                objectName: "trafficJournalPause"
                Layout.fillWidth: true
                enabled: page.liveJournal.length > 0
                highlighted: page.viewPaused
                text: !page.viewPaused ? qsTr("Pause view")
                    : page.newJournalRows > 0 ? qsTr("Resume (%1 new)").arg(page.newJournalRows)
                    : qsTr("Resume view")
                onClicked: {
                    if (page.viewPaused) page.showNewRows()
                    else page.viewPaused = true
                }
            }
            AppButton {
                id: clearList
                objectName: "trafficJournalClear"
                Layout.fillWidth: true
                text: qsTr("Clear the list")
                onClicked: page.routingRules.clearJournal()
            }
        }
    }

    // One menu for every row: says what the rule will match before it is added.
    AppMenu {
        id: rowMenu
        objectName: "trafficJournalRowMenu"
        property var row: null
        readonly property string target: row ? page.ruleTarget(row.target) : ""

        function add(action) {
            if (!row) return
            page.actionError = page.routingRules.addRuleForTarget(row.target, action) === "" ? "added" : "error"
        }

        // Not a MenuItem: the menu sizes it to its width and keyboard
        // navigation skips it.
        Item {
            implicitHeight: menuHeader.implicitHeight + Theme.spacingSmall * 2
            ColumnLayout {
                id: menuHeader
                anchors.fill: parent
                anchors.leftMargin: Theme.spacingMedium
                anchors.rightMargin: Theme.spacingMedium
                anchors.topMargin: Theme.spacingSmall
                anchors.bottomMargin: Theme.spacingSmall
                spacing: 2
                Label {
                    objectName: "trafficJournalMenuTarget"
                    Layout.fillWidth: true
                    text: rowMenu.target
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontLabel
                    font.bold: true
                    wrapMode: Text.WrapAnywhere
                    maximumLineCount: 2
                    elide: Text.ElideRight
                }
                Label {
                    objectName: "trafficJournalMenuScope"
                    Layout.fillWidth: true
                    text: page.isAddressTarget(rowMenu.target)
                        ? qsTr("Rule for this address: any port, every app")
                        : qsTr("Rule for this site and its subdomains, every app")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }
            }
        }
        MenuSeparator {
            contentItem: Rectangle {
                implicitHeight: 1
                color: Theme.outline
            }
        }
        AppMenuItem {
            objectName: "trafficJournalAction_direct"
            text: qsTr("Always directly")
            markColor: page.pathColor("direct")
            onTriggered: rowMenu.add("direct")
        }
        AppMenuItem {
            objectName: "trafficJournalAction_proxy"
            text: qsTr("Always via VPN")
            markColor: page.pathColor("proxy")
            onTriggered: rowMenu.add("proxy")
        }
        AppMenuItem {
            objectName: "trafficJournalAction_block"
            text: qsTr("Block")
            markColor: page.pathColor("block")
            onTriggered: rowMenu.add("block")
        }
    }
}
