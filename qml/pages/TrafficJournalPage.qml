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
    // "" | "added" | "already" | "copied" | "error": the last row action, with
    // the folder or the copied text and the controller's error code.
    property string actionError: ""
    property string actionFolder: ""
    property string actionCode: ""
    // Choosing rows for a folder: a tap marks a row's site or address instead
    // of opening its run, and the view holds still meanwhile.
    property bool selecting: false
    property var selectedTargets: ({})
    readonly property int selectedCount: Object.keys(selectedTargets).length
    property bool pausedForSelection: false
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
        selecting = false
        selectedTargets = ({})
        pausedForSelection = false
    }

    function isSelected(row) {
        return selectedTargets[ruleTarget(row.target)] === true
    }
    function toggleSelected(row) {
        const key = ruleTarget(row.target)
        if (key.length === 0) return
        const next = Object.assign({}, selectedTargets)
        if (next[key]) delete next[key]
        else next[key] = true
        selectedTargets = next
    }
    function startSelecting(row) {
        if (!selecting) {
            pausedForSelection = !viewPaused
            viewPaused = true
            selecting = true
        }
        if (row && !isSelected(row)) toggleSelected(row)
    }
    function stopSelecting() {
        selecting = false
        selectedTargets = ({})
        if (pausedForSelection) viewPaused = false
        pausedForSelection = false
    }
    function selectAllShown() {
        const next = Object.assign({}, selectedTargets)
        for (const row of rows) {
            const key = ruleTarget(row.target)
            if (key.length > 0) next[key] = true
        }
        selectedTargets = next
    }
    // Where "Always directly" and the other quick actions collect their rows.
    function journalFolderName(action) {
        return action === "direct" ? qsTr("From the journal: direct")
            : action === "block" ? qsTr("From the journal: blocked")
            : qsTr("From the journal: via VPN")
    }
    function addToFolder(targets, folder, name, action) {
        return showFolderResult(routingRules.addTargetsToFolder(targets, folder, name, action))
    }
    function showFolderResult(result, quickAction) {
        const error = result && result.error !== undefined ? String(result.error) : "error"
        actionCode = error
        if (error.length > 0) {
            actionError = "error"
            actionFolder = ""
            return error
        }
        const rule = (routingRules.rules || [])[result.folder]
        actionFolder = rule && rule.name ? rule.name : qsTr("rule %1").arg(result.folder + 1)
        actionError = quickAction && !routingRules.enabled ? "savedOff" : result.added > 0 || result.moved > 0 ? "added" : "already"
        return ""
    }
    function copyText(value) {
        if (value.length === 0) return
        clipboardHelper.text = value
        clipboardHelper.selectAll()
        clipboardHelper.copy()
        actionFolder = value
        actionError = "copied"
    }
    function openFolderDialog(targets) {
        if (!available || targets.length === 0) return
        folderDialog.targets = targets
        folderDialog.folders = routingRules.rules || []
        folderDialog.choice = -1
        folderDialog.error = ""
        folderName.text = ""
        folderAction.currentIndex = 0
        folderDialog.open()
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
        return [row.target, row.network, row.engine, row.outbound, row.rule, row.ruleName || ""].join("|")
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
    // name: what the rule was called when it decided. The rules may have
    // changed since, so the number alone says nothing about the present ones.
    function ruleLabel(rule, name) {
        if (rule === "engine-managed") return qsTr("Engine decision unavailable")
        if (rule === "final") return qsTr("default action")
        if (rule === "dns") return qsTr("DNS always via VPN")
        if (rule === "tunnel") return qsTr("all traffic via VPN")
        if (rule === "split") return qsTr("split tunneling")
        if (rule === "killswitch") return qsTr("kill switch")
        if (rule === "default") return qsTr("no rule")
        if (/^u[0-9]+$/.test(rule))
            return name ? qsTr("rule “%1”").arg(name) : qsTr("rule %1").arg(rule.substring(1))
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
        parts.push(ruleLabel(row.rule, row.ruleName))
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

    // Another tab hides the page without closing it.
    property bool watching: false
    function watch(on) {
        if (!available || watching === on) return
        watching = on
        routingRules.setJournalActive(on)
    }
    onVisibleChanged: watch(visible)
    Component.onCompleted: {
        shownJournal = liveJournal.slice()
        watch(visible)
    }
    Component.onDestruction: watch(false)

    background: Rectangle { color: Theme.background }
    header: PageHeader {
        title: qsTr("Traffic journal")
        subtitle: qsTr("Where each connection went and which rule decided it")
        actionIcon: page.available && page.journalStatus !== "off" && !page.selecting ? "check" : ""
        actionName: qsTr("Select rows to add them to a folder")
        onBackClicked: page.backRequested()
        onActionClicked: page.startSelecting(null)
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
            description: qsTr("Records while Devour is running, even with this page closed. Shows the latest 1000 connections of the last 15 minutes; they stay only in this device's memory. Turning it off erases them. Works with every protocol.")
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
            text: page.actionError === "" ? ""
                : page.actionError === "savedOff" ? qsTr("Rule saved. It will take effect when you turn on routing rules.")
                : page.actionError === "added"
                ? (Qt.platform.os === "windows"
                    ? qsTr("Added to “%1”. It takes effect immediately.").arg(page.actionFolder)
                    : qsTr("Added to “%1”. It applies to VLESS, VMess, Trojan and Shadowsocks after you reconnect. Hysteria 2 is unsupported.").arg(page.actionFolder))
                : page.actionError === "already" ? qsTr("Already in “%1”.").arg(page.actionFolder)
                : page.actionError === "copied" ? qsTr("Copied: %1").arg(page.actionFolder)
                : page.actionCode === "limits" ? qsTr("Too many rules or entries. Remove some first.")
                : page.actionCode === "conflict" ? qsTr("Turn off the other split tunneling mode first.")
                : qsTr("Could not add the rule.")
            visible: text.length > 0
            color: page.actionError === "error" ? Theme.danger : Theme.primary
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
                readonly property bool selected: page.selecting && page.isSelected(modelData)
                objectName: "trafficJournalRow" + index
                focusPolicy: rowDelegate.grouped || page.selecting ? Qt.TabFocus : Qt.NoFocus
                width: list.width
                padding: Theme.spacingSmall
                leftPadding: Theme.spacingLarge
                rightPadding: Theme.spacingLarge
                Accessible.checkable: page.selecting
                Accessible.checked: rowDelegate.selected
                background: Rectangle {
                    color: rowDelegate.selected ? Qt.alpha(Theme.primary, 0.10)
                        : rowDelegate.hovered ? Theme.surfaceElevated : "transparent"
                }
                // A left click (or Enter/Space) opens a run to show each record,
                // or marks the row while choosing rows for a folder.
                onClicked: page.selecting ? page.toggleSelected(modelData) : page.toggleGroup(modelData)
                // In an opened run, the record under the pointer.
                function recordAt(x, y) {
                    for (let index = 0; index < memberRows.count; ++index) {
                        const line = memberRows.itemAt(index)
                        if (line && line.contains(line.mapFromItem(rowDelegate, x, y))) return line.modelData
                    }
                    return modelData
                }
                Keys.enabled: rowDelegate.grouped || page.selecting
                Keys.onReturnPressed: event => { if (!event.isAutoRepeat) rowDelegate.click() }
                Keys.onEnterPressed: event => { if (!event.isAutoRepeat) rowDelegate.click() }
                contentItem: RowLayout {
                    spacing: Theme.spacingSmall
                    // The row's check box while choosing: every row of the same
                    // site or address is marked together.
                    Rectangle {
                        objectName: "trafficJournalRowCheck"
                        visible: page.selecting
                        Layout.alignment: Qt.AlignTop
                        Layout.topMargin: 2
                        implicitWidth: 18
                        implicitHeight: 18
                        radius: 5
                        color: rowDelegate.selected ? Theme.primary : "transparent"
                        border.width: 2
                        border.color: rowDelegate.selected ? Theme.primary : Theme.outlineStrong
                        AppIcon {
                            anchors.centerIn: parent
                            width: 14
                            height: 14
                            visible: rowDelegate.selected
                            name: "check"
                            color: Theme.background
                        }
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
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
                                id: memberRows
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
                }
                // Right click on desktop, long press on touch screens.
                TapHandler {
                    acceptedButtons: Qt.RightButton
                    onTapped: eventPoint => page.openRowMenu(rowDelegate,
                        rowDelegate.recordAt(eventPoint.position.x, eventPoint.position.y),
                        eventPoint.position.x, eventPoint.position.y)
                }
                onPressAndHold: page.openRowMenu(rowDelegate, rowDelegate.recordAt(rowDelegate.pressX, rowDelegate.pressY),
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
        // While choosing rows: what to do with them.
        GridLayout {
            id: selectionBar
            objectName: "trafficJournalSelectionBar"
            Layout.fillWidth: true
            Layout.margins: Theme.spacingLarge
            visible: page.available && page.selecting
            rowSpacing: Theme.spacingSmall
            columnSpacing: Theme.spacingSmall
            readonly property bool oneRow: width >= addSelected.implicitWidth + selectShown.implicitWidth
                + endSelection.implicitWidth + 2 * columnSpacing
            columns: oneRow ? 3 : 2
            AppButton {
                id: addSelected
                objectName: "trafficJournalAddSelected"
                Layout.fillWidth: true
                Layout.columnSpan: selectionBar.oneRow ? 1 : 2
                enabled: page.selectedCount > 0
                highlighted: enabled
                text: qsTr("Add to folder (%1)").arg(page.selectedCount)
                onClicked: page.openFolderDialog(Object.keys(page.selectedTargets))
            }
            AppButton {
                id: selectShown
                objectName: "trafficJournalSelectShown"
                Layout.fillWidth: true
                enabled: page.rows.length > 0
                text: qsTr("Select all shown")
                onClicked: page.selectAllShown()
            }
            AppButton {
                id: endSelection
                objectName: "trafficJournalEndSelection"
                Layout.fillWidth: true
                text: qsTr("Done")
                onClicked: page.stopSelecting()
            }
        }
        GridLayout {
            Layout.fillWidth: true
            Layout.margins: Theme.spacingLarge
            visible: page.available && !page.selecting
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

    // Clipboard writes go through a text control.
    TextEdit { id: clipboardHelper; visible: false; textFormat: TextEdit.PlainText }

    // One menu for every row: says what the rule will match before it is added.
    AppMenu {
        id: rowMenu
        objectName: "trafficJournalRowMenu"
        property var row: null
        readonly property string target: row ? page.ruleTarget(row.target) : ""
        // The address behind a site's name; a row without a name has only the target.
        readonly property string address: row && row.domain ? page.ruleTarget(row.destination) : ""

        // The controller gives each quick action priority over earlier conflicts.
        function add(action) {
            if (!row) return
            page.showFolderResult(page.routingRules.applyJournalQuickAction(row.target, page.journalFolderName(action), action,
                row.destination), true)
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
                // A text field, so that part of the address can be selected and copied.
                TextEdit {
                    objectName: "trafficJournalMenuTarget"
                    Layout.fillWidth: true
                    text: rowMenu.target
                    textFormat: TextEdit.PlainText
                    readOnly: true
                    selectByMouse: true
                    activeFocusOnTab: false
                    color: Theme.textPrimary
                    selectionColor: Theme.primary
                    selectedTextColor: Theme.background
                    font.pixelSize: Theme.fontLabel
                    font.bold: true
                    wrapMode: TextEdit.WrapAnywhere
                    HoverHandler { cursorShape: Qt.IBeamCursor }
                }
                Label {
                    objectName: "trafficJournalMenuScope"
                    Layout.fillWidth: true
                    text: page.isAddressTarget(rowMenu.target)
                        ? qsTr("Rule for this address: any port, every app")
                        : qsTr("Rule for this hostname: any port, every app")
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
            objectName: "trafficJournalAction_copy"
            text: page.isAddressTarget(rowMenu.target) ? qsTr("Copy the address") : qsTr("Copy the site name")
            onTriggered: page.copyText(rowMenu.target)
        }
        AppMenuItem {
            objectName: "trafficJournalAction_copyAddress"
            visible: rowMenu.address.length > 0 && rowMenu.address !== rowMenu.target
            height: visible ? implicitHeight : 0
            text: qsTr("Copy the address %1").arg(rowMenu.address)
            onTriggered: page.copyText(rowMenu.address)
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
        MenuSeparator {
            contentItem: Rectangle {
                implicitHeight: 1
                color: Theme.outline
            }
        }
        AppMenuItem {
            objectName: "trafficJournalAction_folder"
            text: qsTr("Add to folder…")
            onTriggered: if (rowMenu.row) page.openFolderDialog([rowMenu.target])
        }
        AppMenuItem {
            objectName: "trafficJournalAction_select"
            text: qsTr("Select several rows")
            enabled: !page.selecting
            onTriggered: if (rowMenu.row) page.startSelecting(rowMenu.row)
        }
    }

    // Rows into a folder: a new one, or a rule that is already in the list.
    AppDialog {
        id: folderDialog
        objectName: "trafficJournalFolderDialog"
        property var targets: []
        // -1: a new folder; otherwise the index of the rule to add to.
        property int choice: -1
        property string error: ""
        // Taken when the dialog opens: the controller hands over a new list on
        // every change, which would rebuild the rows under the pointer.
        property var folders: []
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(page.width - 2 * Theme.spacingLarge, 480)
        modal: true
        title: qsTr("Add to folder")
        onOpened: if (choice < 0) folderName.forceActiveFocus()
        // The same words as in the rule list.
        function matcherLabel(value) {
            return value.startsWith("domain:") ? qsTranslate("RoutingRulesPage", "%1 (with subdomains)").arg(value.slice(7))
                : value.startsWith("full:") ? qsTranslate("RoutingRulesPage", "%1 (without subdomains)").arg(value.slice(5)) : value
        }
        function save() {
            if (!saveFolder.enabled) return
            const action = ["proxy", "direct", "block"][folderAction.currentIndex]
            folderDialog.error = page.addToFolder(folderDialog.targets, folderDialog.choice,
                folderDialog.choice < 0 ? folderName.text : "", action)
            if (folderDialog.error.length === 0) {
                page.stopSelecting()
                folderDialog.close()
            }
        }
        contentItem: ColumnLayout {
            spacing: Theme.spacingSmall
            Label {
                objectName: "trafficJournalFolderTargets"
                Layout.fillWidth: true
                text: folderDialog.targets.length === 1 ? folderDialog.targets[0]
                    : qsTr("Sites and addresses: %1").arg(folderDialog.targets.length) + " — "
                      + folderDialog.targets.slice(0, 3).join(", ") + (folderDialog.targets.length > 3 ? "…" : "")
                textFormat: Text.PlainText
                color: Theme.textPrimary
                font.pixelSize: Theme.fontLabel
                font.bold: true
                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                maximumLineCount: 3
                elide: Text.ElideRight
            }
            Label {
                Layout.fillWidth: true
                text: qsTr("Each one is matched on any port, for every app. A site includes its subdomains.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            AppRadioButton {
                objectName: "trafficJournalFolderNew"
                Layout.fillWidth: true
                text: qsTr("New folder")
                checked: folderDialog.choice < 0
                onClicked: {
                    folderDialog.choice = -1
                    folderName.forceActiveFocus()
                }
            }
            ColumnLayout {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                enabled: folderDialog.choice < 0
                opacity: enabled ? 1 : 0.5
                spacing: Theme.spacingSmall
                TextField {
                    id: folderName
                    objectName: "trafficJournalFolderName"
                    Layout.fillWidth: true
                    maximumLength: 64
                    placeholderText: qsTr("Folder name, for example Games")
                    color: Theme.textPrimary
                    placeholderTextColor: Theme.textSecondary
                    selectionColor: Theme.primary
                    selectedTextColor: Theme.background
                    font.pixelSize: Theme.fontLabel
                    leftPadding: Theme.spacingMedium
                    rightPadding: Theme.spacingMedium
                    Accessible.name: qsTr("Folder name")
                    onTextChanged: folderDialog.error = ""
                    onAccepted: folderDialog.save()
                    background: Rectangle {
                        implicitHeight: Theme.controlHeight
                        radius: Theme.radiusMedium
                        color: Theme.surfaceElevated
                        border.width: 1
                        border.color: folderName.activeFocus ? Theme.primary : Theme.outline
                    }
                }
                AppComboBox {
                    id: folderAction
                    objectName: "trafficJournalFolderAction"
                    Layout.fillWidth: true
                    model: [qsTr("Via VPN"), qsTr("Direct"), qsTr("Block")]
                    Accessible.name: qsTr("What the folder does")
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.topMargin: Theme.spacingTiny
                visible: folderDialog.folders.length > 0
                text: qsTr("Or add to an existing one:")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
            }
            ListView {
                id: folderList
                objectName: "trafficJournalFolderList"
                Layout.fillWidth: true
                // From the count, not contentHeight: a view without height makes no rows.
                Layout.preferredHeight: Math.min(count, 4.5) * Theme.controlHeight
                visible: folderDialog.folders.length > 0
                clip: true
                boundsBehavior: Flickable.StopAtBounds
                model: folderDialog.folders
                ScrollBar.vertical: ScrollBar { policy: folderList.contentHeight > folderList.height ? ScrollBar.AlwaysOn : ScrollBar.AsNeeded }
                delegate: AppRadioButton {
                    id: folderOption
                    required property var modelData
                    required property int index
                    objectName: "trafficJournalFolder" + index
                    width: folderList.width - (folderList.contentHeight > folderList.height ? 12 : 0)
                    checked: folderDialog.choice === index
                    // A rule without a name shows its first entries.
                    readonly property var entries: Array.prototype.slice.call(modelData.matchers || [], 0, 3)
                        .map(matcher => folderDialog.matcherLabel(String(matcher)))
                    text: (index + 1) + ". " + (modelData.name || (entries.join(", ") + ((modelData.count || 0) > 3 ? "…" : "")))
                        + "  ·  "
                        + (modelData.action === "direct" ? qsTr("Direct") : modelData.action === "block" ? qsTr("Block") : qsTr("Via VPN"))
                        + (modelData.enabled === false ? "  ·  " + qsTr("turned off") : "")
                    onClicked: folderDialog.choice = index
                }
            }
            Label {
                objectName: "trafficJournalFolderError"
                Layout.fillWidth: true
                visible: text.length > 0
                text: folderDialog.error.length === 0 ? ""
                    : folderDialog.error === "limits" ? qsTr("Too many rules or entries. Remove some first.")
                    : folderDialog.error === "conflict" ? qsTr("Turn off the other split tunneling mode first.")
                    : qsTr("Could not add the rule.")
                color: Theme.danger
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            RowLayout {
                Layout.fillWidth: true
                Layout.topMargin: Theme.spacingSmall
                spacing: Theme.spacingSmall
                Item { Layout.fillWidth: true }
                AppButton {
                    objectName: "trafficJournalFolderCancel"
                    text: qsTr("Cancel")
                    onClicked: folderDialog.close()
                }
                AppButton {
                    id: saveFolder
                    objectName: "trafficJournalFolderSave"
                    text: qsTr("Add")
                    enabled: page.available && folderDialog.targets.length > 0
                        && (folderDialog.choice >= 0 || folderName.text.trim().length > 0)
                    highlighted: enabled
                    onClicked: folderDialog.save()
                }
            }
        }
    }
}
