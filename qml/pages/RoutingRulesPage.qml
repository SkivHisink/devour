pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Dialogs
import QtQuick.Layouts
import Devour

// Device routing rules. The list shows one page of rules at a time, so it stays
// quick and easy to find a place in however many rules there are; rules are
// edited in a dialog and changed from their right-click menu.
Page {
    id: page
    required property var applicationController
    property var routingRules: null
    readonly property bool available: Boolean(routingRules) && routingRules.available === true
    property string actionError: ""
    property string notice: ""
    property string search: ""
    property string actionFilter: "all"
    property string kindFilter: "all"
    property string stateFilter: "all"
    property bool filtersOpen: false
    // The list keeps its rules in place when the controls above them change
    // height, which would scroll the top out of view. While the user is at
    // the top (or has not scrolled yet) the page stays at the top.
    property bool keepTopInView: true
    // Live apply: "Applying…" while the service works, then "Applied." briefly.
    readonly property var appliedRevision: available ? routingRules.appliedRevision : 0
    property bool justApplied: false
    onAppliedRevisionChanged: if (appliedRevision > 0) { justApplied = true; appliedTimer.restart() }
    Timer { id: appliedTimer; interval: 3000; onTriggered: page.justApplied = false }
    // The service's DNS for name rules (0 unavailable, 1 active, 2 paused
    // because its DNS stopped answering, 3 blocked by the kill switch).
    readonly property int nameRulesDnsState: applicationController
        && applicationController.nameRulesDnsState !== undefined
        ? Number(applicationController.nameRulesDnsState) : 0
    // Deferred calls bound to the page's own functions die with the page, so a
    // late call never reaches a destroyed list.
    function openAtTop() {
        rulesList.positionViewAtBeginning()
        keepTopInView = true
    }
    function returnToTopIfPinned() {
        if (keepTopInView) rulesList.positionViewAtBeginning()
    }
    signal backRequested()
    signal journalRequested()

    // A rule's name: one line, at most 64 characters, like the controller keeps it.
    component RuleNameField: TextField {
        id: nameField
        maximumLength: 64
        placeholderText: qsTr("For example, Games")
        color: Theme.textPrimary
        placeholderTextColor: Theme.textSecondary
        selectionColor: Theme.primary
        selectedTextColor: Theme.background
        font.pixelSize: Theme.fontLabel
        leftPadding: Theme.spacingMedium
        rightPadding: Theme.spacingMedium
        Accessible.name: qsTr("Rule name")
        background: Rectangle {
            implicitHeight: Theme.controlHeight
            radius: Theme.radiusMedium
            color: Theme.surfaceElevated
            border.width: 1
            border.color: nameField.activeFocus ? Theme.primary : Theme.outline
        }
    }

    readonly property var allRules: page.available && page.routingRules.rules ? page.routingRules.rules : []
    // What the list shows: every rule keeps its real number and index.
    readonly property var shownRules: {
        const result = []
        const needle = page.search.trim().toLowerCase()
        for (let index = 0; index < page.allRules.length; ++index) {
            const rule = page.allRules[index]
            if (page.actionFilter !== "all" && rule.action !== page.actionFilter) continue
            const on = rule.enabled !== false
            if (page.stateFilter === "on" && !on) continue
            if (page.stateFilter === "off" && on) continue
            if (page.kindFilter !== "all" && (rule.kinds || []).indexOf(page.kindFilter) < 0) continue
            if (needle.length > 0 && (String(rule.name || "") + "\n" + String(rule.text)).toLowerCase().indexOf(needle) < 0)
                continue
            result.push({index: index, rule: rule})
        }
        return result
    }
    // The search and the filters see every rule; the list shows one page of the result.
    readonly property int rulesPerPage: 50
    property int wantedPage: 0
    readonly property int pageCount: Math.max(1, Math.ceil(shownRules.length / rulesPerPage))
    readonly property int currentPage: Math.max(0, Math.min(wantedPage, pageCount - 1))
    readonly property var pageRules: shownRules.slice(currentPage * rulesPerPage, (currentPage + 1) * rulesPerPage)
    readonly property string filterKey: [search, actionFilter, kindFilter, stateFilter].join("\n")
    onFilterKeyChanged: wantedPage = 0
    // A page that is gone is not remembered: a longer list would reopen it.
    onPageCountChanged: wantedPage = Math.min(wantedPage, pageCount - 1)
    function pageRange(number) {
        return qsTr("%1–%2 of %3").arg(number * rulesPerPage + 1)
            .arg(Math.min((number + 1) * rulesPerPage, shownRules.length)).arg(shownRules.length)
    }
    function goToPage(number) {
        wantedPage = Math.max(0, Math.min(number, pageCount - 1))
        rulesList.forceLayout()
        rulesList.positionViewAtIndex(0, ListView.Beginning)
    }
    // A rule that moved to another page takes the list along.
    function followRule(index) {
        const position = shownRules.findIndex(entry => entry.index === index)
        if (position < 0 || Math.floor(position / rulesPerPage) === currentPage) return
        wantedPage = Math.floor(position / rulesPerPage)
        rulesList.forceLayout()
        rulesList.positionViewAtIndex(position % rulesPerPage, ListView.Contain)
    }
    // Single rules the journal made before it had folders. The folders are the
    // ones the journal's own actions use, so their names come from its page.
    readonly property var journalFolders: ({
        direct: qsTranslate("TrafficJournalPage", "From the journal: direct"),
        proxy: qsTranslate("TrafficJournalPage", "From the journal: via VPN"),
        block: qsTranslate("TrafficJournalPage", "From the journal: blocked")
    })
    readonly property int gatherable: allRules.length > 2 && typeof routingRules.gatherSingleRules === "function"
        ? routingRules.gatherSingleRules(journalFolders, false).gathered : 0
    function gatherSingleRules() {
        const result = routingRules.gatherSingleRules(journalFolders, true)
        act(result.error)
        if (result.error.length > 0) return
        notice = qsTr("Collected rules: %1, folders: %2.").arg(result.gathered).arg(result.folders)
        if (result.left > 0)
            notice += " " + qsTr("Left as they are: %1. Moving them could change where some traffic goes.").arg(result.left)
    }
    // Rules opened to show each entry, by index: how many entries are shown.
    // A rule added or removed shifts the indexes, so every rule closes then.
    property var openRules: ({})
    readonly property int entriesPerStep: 100
    property int openRulesCount: 0
    onAllRulesChanged: {
        if (allRules.length !== openRulesCount) openRules = ({})
        openRulesCount = allRules.length
    }
    function toggleEntries(index) {
        const next = Object.assign({}, openRules)
        if (next[index] !== undefined) delete next[index]
        else next[index] = entriesPerStep
        openRules = next
    }
    function showMoreEntries(index) {
        const next = Object.assign({}, openRules)
        next[index] = (next[index] || entriesPerStep) + entriesPerStep
        openRules = next
    }
    readonly property bool filtering: page.search.trim().length > 0 || page.actionFilter !== "all"
        || page.kindFilter !== "all" || page.stateFilter !== "all"
    // TCP/UDP-only rules are applied only by the Windows agent for now.
    readonly property bool networkChoice: Qt.platform.os === "windows"
    readonly property var networkValues: ["any", "tcp", "udp"]
    // Rules WireGuard/AmneziaWG cannot apply: Direct or Via VPN limited to one transport.
    readonly property var nativeConflicts: {
        const numbers = []
        if (!page.available || !page.routingRules.nativeTunnel) return numbers
        for (let index = 0; index < page.allRules.length; ++index) {
            const rule = page.allRules[index]
            if (rule.enabled !== false && rule.action !== "block" && (rule.network || "any") !== "any")
                numbers.push(index + 1)
        }
        return numbers
    }

    function errorText(code) {
        if (code.startsWith("invalid:"))
            return qsTr("Not a rule: %1. Use a site (example.com), geosite:category, an IP or network, or geoip:country.").arg(code.substring(8))
        switch (code) {
        case "": return ""
        case "empty": return qsTr("Enter at least one site, network or list.")
        case "limits": return qsTr("Too many rules or entries. Remove some first.")
        case "name": return qsTr("The name is too long: use up to 64 characters.")
        case "conflict": return qsTr("Turn off the other split tunneling mode first.")
        case "capability": return qsTr("Update the VPN service to use routing rules.")
        case "admission": return qsTr("The VPN service did not accept the rules. Try again.")
        case "json": return qsTr("This is not valid JSON.")
        case "compound": return qsTr("Devour cannot apply rules that combine sites and IP addresses exactly. Nothing was imported.")
        case "shape": return qsTr("No Xray routing rules found. Paste a config with a \"routing\" block.")
        case "file": return qsTr("Could not read or write the file.")
        case "routing_rules_apply_failed": return qsTr("Could not apply the routing rules. The previous rules are still active.")
        case "routing_rules_rollback_failed": return qsTr("Could not verify the previous routing policy. VPN policy recovery is required.")
        case "routing_rule_network_unsupported":
            return qsTr("WireGuard and AmneziaWG can limit only Block rules to TCP or UDP. Set Direct and Via VPN rules to TCP and UDP.")
        default: return qsTr("Could not change the rules. Try again.")
        }
    }
    function actionLabel(action) {
        return action === "direct" ? qsTr("Direct") : action === "block" ? qsTr("Block") : qsTr("Via VPN")
    }
    function actionColor(action) {
        return action === "direct" ? Theme.warning : action === "block" ? Theme.danger : Theme.primary
    }
    function networkLabel(network) {
        return network === "tcp" ? qsTr("TCP only") : network === "udp" ? qsTr("UDP only") : qsTr("TCP and UDP")
    }
    function act(result) {
        page.notice = ""
        page.actionError = result
    }
    // "domain:" and "full:" look alike but cover different hosts: say it in words.
    function matcherLabel(matcher) {
        const value = String(matcher)
        return value.startsWith("domain:") ? qsTr("%1 (with subdomains)").arg(value.slice(7))
            : value.startsWith("full:") ? qsTr("%1 (without subdomains)").arg(value.slice(5)) : value
    }
    // Two lines on screen never need more than the first entries of a long rule.
    function ruleLabel(rule) {
        const entries = Array.prototype.slice.call(rule.matchers || [], 0, 40).map(page.matcherLabel)
        if (entries.length === 0) return rule.text
        return entries.join(entries.some(entry => entry.startsWith("regexp:")) ? "\n" : ", ")
    }
    // The controller splits entries the same way: a regexp takes the rest of its line.
    readonly property var entryPattern: /regexp:[^\r\n]*|[^,;\s]+/gi
    // The subdomain switch was turned: the entries already marked follow it.
    function withSubdomains(text, included) {
        return text.replace(page.entryPattern, entry => included ? entry.replace(/^full:/i, "domain:")
                                                                 : entry.replace(/^domain:/i, "full:"))
    }
    // A site typed without a prefix means that name only. Prefixes, addresses
    // and *.example.com keep their own meaning.
    function exactSites(text) {
        return text.replace(page.entryPattern, entry => {
            const site = entry.replace(/^https?:\/\//i, "")
            // Only the host counts: a colon in the path is not a prefix.
            const host = site.split("/")[0]
            if (host.indexOf(":") >= 0 || /^[\d.]+(\/\d+)?$/.test(site) || /^\*?\./.test(site)) return entry
            return "full:" + host
        })
    }
    function openEditor(index) {
        page.act("")
        ruleDialog.editingIndex = index
        const rule = index >= 0 ? page.allRules[index] : null
        actionBox.currentIndex = rule ? Math.max(0, ["proxy", "direct", "block"].indexOf(rule.action)) : 0
        networkBox.currentIndex = rule ? Math.max(0, page.networkValues.indexOf(rule.network || "any")) : 0
        const original = rule ? rule.text : ""
        ruleDialog.originalName = rule ? String(rule.name || "") : ""
        ruleName.text = ruleDialog.originalName
        matcherInput.text = original
        const matchers = rule ? Array.prototype.slice.call(rule.matchers || []) : []
        subdomainSwitch.checked = !matchers.some(value => value.startsWith("full:"))
            || matchers.some(value => value.startsWith("domain:"))
        // Even a clipped value can still look like a valid matcher.
        ruleDialog.incomplete = matcherInput.text !== original
        matcherInput.cursorPosition = 0
        ruleDialog.error = ""
        ruleDialog.open()
    }
    function openRuleMenu(item, entry, x, y) {
        if (!page.available) return
        ruleMenu.entry = entry
        ruleMenu.popup(item, x, y)
    }
    function importResultText(result) {
        return qsTr("Imported rules: %1. Skipped rules: %2, skipped entries: %3 (ports and other conditions are not supported).")
            .arg(result.count).arg(result.skippedRules).arg(result.skippedValues)
    }
    function finishImport(result) {
        const allSkipped = result.error === "empty" && result.skippedRules > 0
        page.act(allSkipped ? "" : result.error)
        if (result.error.length === 0 || allSkipped)
            page.notice = page.importResultText(result)
        if (result.error.length === 0) {
            // Another set of rules: start from its first one.
            page.wantedPage = 0
            rulesList.forceLayout()
            page.openAtTop()
        }
        return result.error.length === 0
    }

    background: Rectangle { color: Theme.background }
    header: PageHeader {
        title: qsTr("Routing rules")
        subtitle: qsTr("Choose what goes through the VPN, directly or nowhere")
        // The journal stays one tap away however long the page is.
        actionIcon: page.available && page.routingRules.journalAvailable ? "sliders" : ""
        actionName: qsTr("Traffic journal")
        onBackClicked: page.backRequested()
        onActionClicked: page.journalRequested()
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // The rules with their controls as the list header: never a page
        // longer than the window, and the list keeps the space.
        ListView {
            id: rulesList
            objectName: "routingRulesList"
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            spacing: Theme.spacingTiny
            boundsBehavior: Flickable.StopAtBounds
            model: page.pageRules
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
            // Any scroll by the user (drag, wheel, scroll bar) moves contentY; a header
            // that grows moves only originY, so this tracks the user alone.
            onContentYChanged: page.keepTopInView = rulesList.contentY <= rulesList.originY + 1
            // While the header is still being laid out the view settles its first
            // position; open the page at the top once that has happened.
            Component.onCompleted: Qt.callLater(page.openAtTop)
            onVisibleChanged: if (visible) Qt.callLater(page.openAtTop)
            // Everything above the rules scrolls with them, so the rules get the
            // whole height once the controls are scrolled away.
            header: Component {
                ColumnLayout {
                    width: rulesList.width
                    spacing: Theme.spacingSmall
                    onHeightChanged: if (page.keepTopInView) Qt.callLater(page.returnToTopIfPinned)

                    Label {
                        Layout.fillWidth: true
                        Layout.margins: Theme.spacingLarge
                        visible: !page.available
                        text: qsTr("Routing rules are not available on this platform yet.")
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }

                    ToggleRow {
                        id: rulesToggle
                        objectName: "routingRulesToggle"
                        Layout.fillWidth: true
                        visible: page.available
                        text: qsTr("Use routing rules")
                        description: qsTr("Rules are checked from top to bottom; the first match decides. While they are on, site split tunneling is off and per-application routing waits; turning the rules off brings it back.")
                        checked: page.available && page.routingRules.enabled
                        onClicked: {
                            page.act(page.routingRules.setEnabled(rulesToggle.checked))
                            rulesToggle.checked = Qt.binding(function() { return page.available && page.routingRules.enabled })
                        }
                    }
                    Label {
                        objectName: "routingRulesBrowserDnsNotice"
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: rulesToggle.checked
                        text: qsTr("Secure DNS (DNS over HTTPS) configured in your browser can bypass name rules. Set your browser to use system DNS.")
                        color: Theme.warning
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    NavigationRow {
                        objectName: "routingRulesJournalRow"
                        Layout.fillWidth: true
                        visible: page.available && page.routingRules.journalAvailable
                        iconName: "sliders"
                        text: qsTr("Traffic journal")
                        value: qsTr("See where each connection went")
                        onClicked: page.journalRequested()
                    }
                    Label {
                        objectName: "routingRulesProtocolNotice"
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: page.available
                        text: Qt.platform.os === "windows"
                            ? qsTr("On Windows, routing rules work with VLESS, VMess, Trojan, Shadowsocks, WireGuard, AmneziaWG and Hysteria 2.")
                            : qsTr("Routing rules work with VLESS, VMess, Trojan and Shadowsocks. Hysteria 2 is unsupported.")
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        objectName: "routingRulesWireGuardNotice"
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        // The details stay folded until asked for: the rules need the room.
                        visible: page.available && Qt.platform.os === "windows" && wireGuardMore.expanded
                        text: qsTr("With WireGuard and AmneziaWG, name rules apply to DNS lookups handled by the VPN. Blocked names return NXDOMAIN for all transports. When the VPN sees the same address for a Direct name and a name routed via VPN, the VPN takes priority while both answers are current. IP rules still apply. Cached lookups, external DNS and literal addresses can miss name rules. IPv6 answers for Direct names use the VPN. IPv6 IP rules that select Direct block traffic. Some reserved IPv4 addresses are ineligible for Direct. These routing rules apply to all applications.")
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    AppButton {
                        id: wireGuardMore
                        objectName: "routingRulesWireGuardMore"
                        property bool expanded: false
                        Layout.leftMargin: Theme.spacingLarge
                        visible: page.available && Qt.platform.os === "windows"
                        text: expanded ? qsTr("Less") : qsTr("More about WireGuard rules")
                        onClicked: expanded = !expanded
                    }
                    Label {
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: page.available && page.routingRules.enabled && !page.routingRules.protocolSupported
                        text: qsTr("Choose a supported protocol in \"Protocol and routing\" or turn the rules off.")
                        color: Theme.warning
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        objectName: "routingRulesNetworkWarning"
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: page.nativeConflicts.length > 0
                        text: qsTr("Rules %1 limit Direct or Via VPN to TCP or UDP. WireGuard and AmneziaWG cannot do that, so the VPN will not connect: set these rules to TCP and UDP or turn them off.")
                            .arg(page.nativeConflicts.join(", "))
                        color: Theme.warning
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        objectName: "routingRulesApplyState"
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: text.length > 0
                        text: !page.available || page.routingRules.reconnectRequired ? ""
                            : page.routingRules.applyPending ? qsTr("Applying routing rules…")
                            : page.justApplied ? qsTr("Applied.") : ""
                        color: Theme.primary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: page.available && page.routingRules.reconnectRequired
                        text: qsTr("Saved. Reconnect the VPN to apply the new rules.")
                        color: Theme.warning
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        objectName: "routingRulesDnsState"
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: text.length > 0
                        text: !page.available || !page.routingRules.enabled ? ""
                            : page.nameRulesDnsState === 2
                                ? qsTr("Name rules paused: DNS unavailable. The internet keeps working and IP rules still apply. Name rules resume when DNS answers again.")
                            : page.nameRulesDnsState === 3
                                ? qsTr("Name rules unavailable: DNS blocked by kill switch.")
                            : ""
                        color: Theme.warning
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        objectName: "routingRulesError"
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        text: page.errorText(page.actionError.length > 0 ? page.actionError
                            : page.available ? page.routingRules.error : "")
                        visible: text.length > 0
                        color: Theme.danger
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        objectName: "routingRulesNotice"
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        text: page.notice
                        visible: text.length > 0
                        color: Theme.primary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }

                    // Toolbar: add, import, export.
                    RowLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: page.available
                        spacing: Theme.spacingSmall
                        AppButton {
                            objectName: "routingRuleAdd"
                            Layout.fillWidth: true
                            highlighted: true
                            text: qsTr("Add rule")
                            onClicked: page.openEditor(-1)
                        }
                        AppButton {
                            id: importButton
                            objectName: "routingRulesImport"
                            Layout.minimumWidth: implicitWidth
                            text: qsTr("Import")
                            onClicked: importMenu.popup(importButton, 0, importButton.height)
                        }
                        AppButton {
                            id: exportButton
                            objectName: "routingRulesExport"
                            Layout.minimumWidth: implicitWidth
                            text: qsTr("Export")
                            onClicked: exportMenu.popup(exportButton, 0, exportButton.height)
                        }
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: page.available
                        spacing: Theme.spacingSmall
                        Label {
                            Layout.fillWidth: true
                            text: qsTr("Everything else")
                            color: Theme.textPrimary
                            font.pixelSize: Theme.fontLabel
                        }
                        AppComboBox {
                            id: finalBox
                            objectName: "routingRulesFinal"
                            model: [qsTr("Via VPN"), qsTr("Direct")]
                            currentIndex: page.available && page.routingRules.finalAction === "direct" ? 1 : 0
                            onActivated: function(index) {
                                page.act(page.routingRules.setFinalAction(index === 1 ? "direct" : "proxy"))
                            }
                        }
                    }
                    // Search, and the filters behind one button so the rules keep the room.
                    RowLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: page.available
                        spacing: Theme.spacingSmall
                        AppSearchField {
                            id: searchField
                            objectName: "routingRulesSearch"
                            Layout.fillWidth: true
                            text: page.search
                            placeholderText: qsTr("Search rules: site, list or address")
                            onTextChanged: {
                                if (page.search === text) return
                                const hadFocus = activeFocus
                                page.search = text
                                // Resetting the list model can focus its first result.
                                if (hadFocus && !activeFocus) searchField.forceActiveFocus()
                            }
                        }
                        AppButton {
                            objectName: "routingRulesFiltersButton"
                            Layout.minimumWidth: implicitWidth
                            text: qsTr("Filters")
                            highlighted: page.filtersOpen || page.actionFilter !== "all" || page.kindFilter !== "all" || page.stateFilter !== "all"
                            onClicked: page.filtersOpen = !page.filtersOpen
                        }
                    }
                    GridLayout {
                        objectName: "routingRulesFilters"
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: page.available && (page.filtersOpen || page.actionFilter !== "all"
                            || page.kindFilter !== "all" || page.stateFilter !== "all")
                        columns: page.width < 520 ? 1 : 3
                        rowSpacing: Theme.spacingTiny
                        columnSpacing: Theme.spacingSmall
                        AppComboBox {
                            id: actionFilterBox
                            objectName: "routingRulesActionFilter"
                            Layout.fillWidth: true
                            readonly property var values: ["all", "proxy", "direct", "block"]
                            model: [qsTr("Any action"), qsTr("Via VPN"), qsTr("Direct"), qsTr("Block")]
                            currentIndex: Math.max(0, values.indexOf(page.actionFilter))
                            onActivated: function(index) { page.actionFilter = values[index] }
                        }
                        AppComboBox {
                            id: kindFilterBox
                            objectName: "routingRulesKindFilter"
                            Layout.fillWidth: true
                            readonly property var values: ["all", "site", "pattern", "list", "address", "country"]
                            model: [qsTr("Any type"), qsTr("Sites"), qsTr("Keywords and patterns"), qsTr("Site lists (geosite)"),
                                    qsTr("Addresses and networks"), qsTr("Countries (geoip)")]
                            currentIndex: Math.max(0, values.indexOf(page.kindFilter))
                            onActivated: function(index) { page.kindFilter = values[index] }
                        }
                        AppComboBox {
                            id: stateFilterBox
                            objectName: "routingRulesStateFilter"
                            Layout.fillWidth: true
                            readonly property var values: ["all", "on", "off"]
                            model: [qsTr("On and off"), qsTr("Only on"), qsTr("Only off")]
                            currentIndex: Math.max(0, values.indexOf(page.stateFilter))
                            onActivated: function(index) { page.stateFilter = values[index] }
                        }
                    }
                    Label {
                        objectName: "routingRulesCount"
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: page.available && page.allRules.length > 0
                        text: page.filtering
                            ? qsTr("Shown: %1 of %2. The numbers are the order in which the rules are checked.").arg(page.shownRules.length).arg(page.allRules.length)
                            : qsTr("Rules: %1. They are checked from number 1 down. Right-click a rule or press ••• to change it.").arg(page.allRules.length)
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    RowLayout {
                        objectName: "routingRulesGather"
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        visible: page.available && page.gatherable > 2
                        spacing: Theme.spacingSmall
                        Label {
                            Layout.fillWidth: true
                            text: qsTr("Rules with a single site or address: %1. They can be collected into folders; traffic keeps going the same way.").arg(page.gatherable)
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontCaption
                            wrapMode: Text.WordWrap
                        }
                        AppButton {
                            objectName: "routingRulesGatherButton"
                            text: qsTr("Collect")
                            Accessible.name: qsTr("Collect single rules into folders")
                            onClicked: page.gatherSingleRules()
                        }
                    }
                    Item { Layout.preferredHeight: Theme.spacingTiny }
                }
            }
            // The view places its delegates at x 0: the card keeps its margins
            // inside a full-width slot.
            delegate: Item {
                id: ruleSlot
                required property var modelData
                width: rulesList.width
                implicitHeight: ruleRow.implicitHeight
                Rectangle {
                    id: ruleRow
                    readonly property var modelData: ruleSlot.modelData
                    readonly property int ruleIndex: modelData.index
                    readonly property var rule: modelData.rule
                    readonly property bool ruleOn: rule.enabled !== false
                    readonly property int entryCount: rule.count || 0
                    readonly property bool entriesOpen: entryCount > 1 && page.openRules[ruleIndex] !== undefined
                    readonly property int entriesShown: entriesOpen ? Math.min(entryCount, page.openRules[ruleIndex]) : 0
                    objectName: "routingRuleRow" + ruleIndex
                    width: parent.width - 2 * Theme.spacingLarge
                    x: Theme.spacingLarge
                    implicitHeight: ruleLayout.implicitHeight + 2 * Theme.spacingSmall
                    height: implicitHeight
                    radius: Theme.radiusMedium
                    color: ruleHover.hovered ? Theme.surfaceElevated : Theme.surface
                    border.width: 1
                    border.color: Theme.outline
                    HoverHandler { id: ruleHover }
                    RowLayout {
                        id: ruleLayout
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.leftMargin: Theme.spacingMedium
                        anchors.rightMargin: Theme.spacingSmall
                        spacing: Theme.spacingSmall
                        Label {
                            objectName: "routingRuleNumber"
                            // An opened rule is tall: its controls stay at its top.
                            Layout.alignment: ruleRow.entriesOpen ? Qt.AlignTop : Qt.AlignVCenter
                            Layout.topMargin: ruleRow.entriesOpen ? Theme.spacingSmall : 0
                            // Every number takes the width of the longest one.
                            Layout.minimumWidth: ruleMetrics.advanceWidth(String(Math.max(64, page.allRules.length)) + ".")
                            text: (ruleRow.ruleIndex + 1) + "."
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontLabel
                            FontMetrics { id: ruleMetrics; font.pixelSize: Theme.fontLabel }
                        }
                        AppSwitch {
                            objectName: "routingRuleEnabled"
                            Layout.alignment: ruleRow.entriesOpen ? Qt.AlignTop : Qt.AlignVCenter
                            checked: ruleRow.ruleOn
                            Accessible.name: ruleRow.ruleOn ? qsTr("Turn this rule off") : qsTr("Turn this rule on")
                            ToolTip.visible: Theme.hoverTooltipsEnabled && hovered
                            ToolTip.delay: 600
                            ToolTip.text: ruleRow.ruleOn ? qsTr("On: the rule is used") : qsTr("Off: the rule is kept but not used")
                            onClicked: {
                                page.act(page.routingRules.setRuleEnabled(ruleRow.ruleIndex, checked))
                                checked = Qt.binding(function() { return ruleRow.ruleOn })
                            }
                        }
                        // Action (and TCP/UDP limit) above the matchers, so the
                        // matchers keep the card's width even on a phone.
                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: Theme.spacingTiny
                            // Wraps on a phone: the entry count goes to its own line.
                            Flow {
                                Layout.fillWidth: true
                                spacing: Theme.spacingSmall
                                StatusBadge {
                                    objectName: "routingRuleActionBadge"
                                    showsDot: false
                                    opacity: ruleRow.ruleOn ? 1 : 0.5
                                    text: page.actionLabel(ruleRow.rule.action)
                                    accentColor: page.actionColor(ruleRow.rule.action)
                                }
                                StatusBadge {
                                    objectName: "routingRuleNetworkBadge"
                                    visible: (ruleRow.rule.network || "any") !== "any"
                                    showsDot: false
                                    opacity: ruleRow.ruleOn ? 1 : 0.5
                                    text: page.networkLabel(ruleRow.rule.network)
                                    accentColor: Theme.textSecondary
                                }
                                // Outlined, with a chevron: the count opens the entry list.
                                AbstractButton {
                                    id: entriesButton
                                    objectName: "routingRuleEntries"
                                    visible: ruleRow.entryCount > 1
                                    height: Math.round(Theme.controlHeight * 0.62)
                                    leftPadding: Theme.spacingSmall
                                    rightPadding: Theme.spacingSmall - 2
                                    hoverEnabled: true
                                    focusPolicy: Qt.TabFocus
                                    text: qsTr("Entries: %1").arg(ruleRow.entryCount)
                                    Accessible.name: ruleRow.entriesOpen ? qsTr("Hide the entries of this rule")
                                                                         : qsTr("Show the entries of this rule: %1").arg(ruleRow.entryCount)
                                    onClicked: page.toggleEntries(ruleRow.ruleIndex)
                                    contentItem: Row {
                                        spacing: 2
                                        Label {
                                            anchors.verticalCenter: parent.verticalCenter
                                            text: entriesButton.text
                                            color: Theme.textSecondary
                                            font.pixelSize: Theme.fontCaption
                                            font.bold: true
                                        }
                                        AppIcon {
                                            anchors.verticalCenter: parent.verticalCenter
                                            width: 14
                                            height: 14
                                            name: "chevron"
                                            color: Theme.textSecondary
                                            rotation: ruleRow.entriesOpen ? 270 : 90
                                        }
                                    }
                                    background: Rectangle {
                                        radius: height / 2
                                        color: entriesButton.hovered ? Theme.surfaceElevated : "transparent"
                                        border.width: 1
                                        border.color: ruleRow.entriesOpen || entriesButton.visualFocus ? Theme.primary : Theme.outline
                                    }
                                }
                            }
                            Label {
                                objectName: "routingRuleName"
                                Layout.fillWidth: true
                                visible: text.length > 0
                                text: String(ruleRow.rule.name || "")
                                textFormat: Text.PlainText
                                color: ruleRow.ruleOn ? Theme.textPrimary : Theme.textSecondary
                                font.pixelSize: Theme.fontLabel
                                font.bold: true
                                font.strikeout: !ruleRow.ruleOn
                                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                maximumLineCount: 2
                                elide: Text.ElideRight
                            }
                            Label {
                                objectName: "routingRuleText"
                                Layout.fillWidth: true
                                visible: !ruleRow.entriesOpen
                                text: page.ruleLabel(ruleRow.rule)
                                textFormat: Text.PlainText
                                color: ruleRow.rule.name ? Theme.textSecondary : ruleRow.ruleOn ? Theme.textPrimary : Theme.textSecondary
                                font.pixelSize: ruleRow.rule.name ? Theme.fontCaption : Theme.fontLabel
                                font.strikeout: !ruleRow.ruleOn
                                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                maximumLineCount: 2
                                elide: Text.ElideRight
                            }
                            // Every entry of an opened rule, in steps, each with
                            // its own remove button. The last entry goes only
                            // with the rule.
                            ColumnLayout {
                                objectName: "routingRuleEntryList"
                                Layout.fillWidth: true
                                visible: ruleRow.entriesOpen
                                spacing: 2
                                Repeater {
                                    model: ruleRow.entriesOpen
                                        ? Array.prototype.slice.call(ruleRow.rule.matchers || [], 0, ruleRow.entriesShown) : []
                                    delegate: RowLayout {
                                        id: entryRow
                                        required property var modelData
                                        required property int index
                                        objectName: "routingRuleEntry" + index
                                        Layout.fillWidth: true
                                        spacing: Theme.spacingSmall
                                        Label {
                                            Layout.fillWidth: true
                                            text: page.matcherLabel(entryRow.modelData)
                                            textFormat: Text.PlainText
                                            color: ruleRow.ruleOn ? Theme.textPrimary : Theme.textSecondary
                                            font.pixelSize: Theme.fontCaption
                                            wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                            maximumLineCount: 3
                                            elide: Text.ElideRight
                                        }
                                        AbstractButton {
                                            id: entryRemove
                                            objectName: "routingRuleEntryRemove"
                                            implicitWidth: Theme.mobilePlatform ? 36 : 24
                                            implicitHeight: implicitWidth
                                            hoverEnabled: true
                                            focusPolicy: Qt.TabFocus
                                            Accessible.name: qsTr("Remove %1 from the rule").arg(page.matcherLabel(entryRow.modelData))
                                            ToolTip.visible: Theme.hoverTooltipsEnabled && hovered
                                            ToolTip.delay: 600
                                            ToolTip.text: qsTr("Remove from the rule")
                                            onClicked: page.act(page.routingRules.removeMatcher(ruleRow.ruleIndex, String(entryRow.modelData)))
                                            contentItem: Item {
                                                AppIcon {
                                                    anchors.centerIn: parent
                                                    width: 12
                                                    height: 12
                                                    name: "close"
                                                    color: entryRemove.hovered || entryRemove.visualFocus ? Theme.danger : Theme.textSecondary
                                                }
                                            }
                                            background: Rectangle {
                                                radius: height / 2
                                                color: "transparent"
                                                border.width: 1
                                                border.color: entryRemove.hovered || entryRemove.visualFocus
                                                    ? Qt.alpha(Theme.danger, 0.6) : Theme.outline
                                            }
                                        }
                                    }
                                }
                                AppButton {
                                    objectName: "routingRuleEntriesMore"
                                    Layout.alignment: Qt.AlignLeft
                                    visible: ruleRow.entriesShown < ruleRow.entryCount
                                    text: qsTr("Show more: %1 left").arg(ruleRow.entryCount - ruleRow.entriesShown)
                                    onClicked: page.showMoreEntries(ruleRow.ruleIndex)
                                }
                            }
                        }
                        AppButton {
                            id: ruleMenuButton
                            objectName: "routingRuleMenuButton"
                            Layout.alignment: ruleRow.entriesOpen ? Qt.AlignTop : Qt.AlignVCenter
                            Layout.preferredWidth: Theme.controlHeight
                            Layout.minimumWidth: Theme.controlHeight
                            text: ""
                            contentItem: Item {
                                implicitWidth: 18
                                implicitHeight: 18
                                AppIcon {
                                    anchors.centerIn: parent
                                    width: 18
                                    height: 18
                                    name: "more"
                                    color: Theme.textPrimary
                                }
                            }
                            Accessible.name: qsTr("Rule actions")
                            ToolTip.visible: Theme.hoverTooltipsEnabled && hovered
                            ToolTip.delay: 600
                            ToolTip.text: qsTr("Edit, move, turn off or delete")
                            onClicked: page.openRuleMenu(ruleMenuButton, ruleRow.modelData, 0, ruleMenuButton.height)
                        }
                    }
                    // Right click on desktop, long press on touch screens; double click edits.
                    TapHandler {
                        acceptedButtons: Qt.RightButton
                        onTapped: eventPoint => page.openRuleMenu(ruleRow, ruleRow.modelData,
                            eventPoint.position.x, eventPoint.position.y)
                    }
                    TapHandler {
                        acceptedButtons: Qt.LeftButton
                        onDoubleTapped: page.openEditor(ruleRow.ruleIndex)
                        onLongPressed: page.openRuleMenu(ruleRow, ruleRow.modelData, ruleRow.width / 2, ruleRow.height / 2)
                    }
                }
            }
            footer: page.available && page.shownRules.length === 0 ? emptyRules : null
            Component {
                id: emptyRules
                Label {
                    objectName: "routingRulesEmpty"
                    x: Theme.spacingLarge
                    width: Math.max(0, rulesList.width - 2 * Theme.spacingLarge)
                    topPadding: Theme.spacingLarge
                    bottomPadding: Theme.spacingLarge
                    text: page.allRules.length === 0
                        ? qsTr("No rules yet: everything follows \"Everything else\". Add a rule or import a list.")
                        : qsTr("No rules match the search and filters.")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                }
            }
        }
        // Under the list, not in it: always in sight, so turning a page needs no scrolling.
        RowLayout {
            objectName: "routingRulesPager"
            Layout.alignment: Qt.AlignHCenter
            Layout.margins: Theme.spacingSmall
            visible: page.available && page.pageCount > 1
            spacing: Theme.spacingSmall
            component PageButton: AppButton {
                id: pageButton
                property bool back: false
                implicitWidth: Theme.controlHeight
                leftPadding: 0
                rightPadding: 0
                text: ""
                contentItem: Item {
                    AppIcon {
                        anchors.centerIn: parent
                        width: 18
                        height: 18
                        name: "chevron"
                        rotation: pageButton.back ? 180 : 0
                        color: Theme.textPrimary
                        opacity: pageButton.enabled ? 1 : 0.5
                    }
                }
            }
            PageButton {
                objectName: "routingRulesPreviousPage"
                back: true
                enabled: page.currentPage > 0
                Accessible.name: qsTr("Previous page")
                onClicked: page.goToPage(page.currentPage - 1)
            }
            AppComboBox {
                id: pageBox
                objectName: "routingRulesPageChoice"
                Layout.preferredWidth: 190
                Accessible.name: qsTr("Rules shown")
                model: Array.from({length: page.pageCount}, (unused, number) => page.pageRange(number))
                // The box forgets its choice whenever the number of rules changes.
                displayText: page.pageRange(page.currentPage)
                popup.onAboutToShow: pageBox.currentIndex = page.currentPage
                Keys.onPressed: event => { pageBox.currentIndex = page.currentPage; event.accepted = false }
                onActivated: index => page.goToPage(index)
                // The list opens upwards: below there is no room.
                popup.y: -popup.height - 4
            }
            PageButton {
                objectName: "routingRulesNextPage"
                enabled: page.currentPage < page.pageCount - 1
                Accessible.name: qsTr("Next page")
                onClicked: page.goToPage(page.currentPage + 1)
            }
        }
    }

    // One menu per rule, opened by right click or the ••• button.
    AppMenu {
        id: ruleMenu
        objectName: "routingRuleMenu"
        property var entry: null
        readonly property int ruleIndex: entry ? entry.index : -1
        readonly property bool ruleOn: entry ? entry.rule.enabled !== false : true
        readonly property int last: page.allRules.length - 1
        function move(to) {
            // Opened entry lists stay with their index, not their rule.
            page.openRules = ({})
            const error = page.routingRules.moveRule(ruleMenu.ruleIndex, to)
            page.act(error)
            if (error.length === 0) page.followRule(to)
        }

        Item {
            implicitHeight: menuTitle.implicitHeight + Theme.spacingSmall * 2
            Label {
                id: menuTitle
                objectName: "routingRuleMenuTitle"
                anchors.fill: parent
                anchors.margins: Theme.spacingSmall
                anchors.leftMargin: Theme.spacingMedium
                text: ruleMenu.entry ? qsTr("Rule %1: %2").arg(ruleMenu.ruleIndex + 1)
                                           .arg(ruleMenu.entry.rule.name || page.ruleLabel(ruleMenu.entry.rule)) : ""
                color: Theme.textPrimary
                font.pixelSize: Theme.fontLabel
                font.bold: true
                wrapMode: Text.WrapAnywhere
                maximumLineCount: 2
                elide: Text.ElideRight
            }
        }
        MenuSeparator { contentItem: Rectangle { implicitHeight: 1; color: Theme.outline } }
        AppMenuItem {
            objectName: "routingRuleMenuEdit"
            text: qsTr("Edit")
            onTriggered: page.openEditor(ruleMenu.ruleIndex)
        }
        AppMenuItem {
            objectName: "routingRuleMenuRename"
            text: qsTr("Rename")
            onTriggered: {
                page.act("")
                renameDialog.ruleIndex = ruleMenu.ruleIndex
                renameField.text = ruleMenu.entry ? String(ruleMenu.entry.rule.name || "") : ""
                renameDialog.error = ""
                renameDialog.open()
            }
        }
        AppMenuItem {
            objectName: "routingRuleMenuToggle"
            text: ruleMenu.ruleOn ? qsTr("Turn off (keep the rule)") : qsTr("Turn on")
            onTriggered: page.act(page.routingRules.setRuleEnabled(ruleMenu.ruleIndex, !ruleMenu.ruleOn))
        }
        MenuSeparator { contentItem: Rectangle { implicitHeight: 1; color: Theme.outline } }
        AppMenuItem {
            objectName: "routingRuleMenuTop"
            text: qsTr("Move to the top (checked first)")
            enabled: ruleMenu.ruleIndex > 0
            onTriggered: ruleMenu.move(0)
        }
        AppMenuItem {
            objectName: "routingRuleMenuUp"
            text: qsTr("Move up")
            enabled: ruleMenu.ruleIndex > 0
            onTriggered: ruleMenu.move(ruleMenu.ruleIndex - 1)
        }
        AppMenuItem {
            objectName: "routingRuleMenuDown"
            text: qsTr("Move down")
            enabled: ruleMenu.ruleIndex >= 0 && ruleMenu.ruleIndex < ruleMenu.last
            onTriggered: ruleMenu.move(ruleMenu.ruleIndex + 1)
        }
        AppMenuItem {
            objectName: "routingRuleMenuBottom"
            text: qsTr("Move to the bottom (checked last)")
            enabled: ruleMenu.ruleIndex >= 0 && ruleMenu.ruleIndex < ruleMenu.last
            onTriggered: ruleMenu.move(ruleMenu.last)
        }
        MenuSeparator { contentItem: Rectangle { implicitHeight: 1; color: Theme.outline } }
        AppMenuItem {
            objectName: "routingRuleMenuDelete"
            text: qsTr("Delete")
            markColor: Theme.danger
            onTriggered: page.act(page.routingRules.removeRule(ruleMenu.ruleIndex))
        }
    }

    AppMenu {
        id: importMenu
        objectName: "routingRulesImportMenu"
        AppMenuItem {
            objectName: "routingRulesImportFile"
            text: qsTr("From a file…")
            onTriggered: openFileDialog.open()
        }
        AppMenuItem {
            objectName: "routingRulesImportPaste"
            text: qsTr("Paste Xray JSON…")
            onTriggered: { jsonArea.text = ""; importDialog.importError = ""; importDialog.open() }
        }
    }
    AppMenu {
        id: exportMenu
        objectName: "routingRulesExportMenu"
        AppMenuItem {
            objectName: "routingRulesExportFile"
            text: qsTr("To a file…")
            onTriggered: saveFileDialog.open()
        }
        AppMenuItem {
            objectName: "routingRulesExportCopy"
            text: qsTr("Copy to the clipboard")
            onTriggered: {
                clipboardHelper.text = page.routingRules.exportJson()
                clipboardHelper.selectAll()
                clipboardHelper.copy()
                page.act("")
                page.notice = qsTr("Rules copied to the clipboard.")
            }
        }
    }
    // Clipboard writes go through a text control.
    TextEdit { id: clipboardHelper; visible: false }

    FileDialog {
        id: openFileDialog
        objectName: "routingRulesOpenFile"
        title: qsTr("Import routing rules")
        fileMode: FileDialog.OpenFile
        nameFilters: [qsTr("Rules files (*.json)"), qsTr("All files (*)")]
        onAccepted: page.finishImport(page.routingRules.importFromFile(selectedFile))
    }
    FileDialog {
        id: saveFileDialog
        objectName: "routingRulesSaveFile"
        title: qsTr("Export routing rules")
        fileMode: FileDialog.SaveFile
        defaultSuffix: "json"
        nameFilters: [qsTr("Rules files (*.json)")]
        onAccepted: {
            const error = page.routingRules.exportToFile(selectedFile)
            page.act(error)
            if (error.length === 0) page.notice = qsTr("Rules saved to the file.")
        }
    }

    // Add or edit one rule.
    AppDialog {
        id: ruleDialog
        objectName: "routingRuleDialog"
        property int editingIndex: -1
        property string error: ""
        property bool incomplete: false
        property string originalName: ""
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(page.width - 2 * Theme.spacingLarge, 560)
        modal: true
        title: editingIndex >= 0 ? qsTr("Edit rule %1").arg(editingIndex + 1) : qsTr("New rule")
        onOpened: matcherInput.forceActiveFocus()
        contentItem: ColumnLayout {
            spacing: Theme.spacingSmall
            Label {
                text: qsTr("Name (optional)")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
            }
            RuleNameField {
                id: ruleName
                objectName: "routingRuleNameInput"
                Layout.fillWidth: true
            }
            Label {
                text: qsTr("Action")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
            }
            AppComboBox {
                id: actionBox
                objectName: "routingRuleAction"
                Layout.fillWidth: true
                model: [qsTr("Via VPN"), qsTr("Direct"), qsTr("Block")]
            }
            Label {
                visible: page.networkChoice
                text: qsTr("Traffic")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
            }
            AppComboBox {
                id: networkBox
                objectName: "routingRuleNetwork"
                Layout.fillWidth: true
                visible: page.networkChoice
                model: [qsTr("TCP and UDP"), qsTr("TCP only"), qsTr("UDP only")]
            }
            Label {
                text: qsTr("Sites, lists and networks")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
            }
            // TextArea can round-trip an entire rule without TextField's
            // maximumLength truncation. Each regexp keeps its own line.
            ScrollView {
                Layout.fillWidth: true
                // On a small phone the field gives way, so the buttons stay on screen.
                Layout.fillHeight: true
                Layout.minimumHeight: Theme.controlHeight
                Layout.preferredHeight: 2 * Theme.controlHeight
                Layout.maximumHeight: 2 * Theme.controlHeight
                contentWidth: availableWidth
                // The text wraps; Qt would size the bar by the one-line placeholder.
                ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                TextArea {
                    id: matcherInput
                    objectName: "routingRuleMatchers"
                    readOnly: ruleDialog.incomplete
                    textFormat: TextEdit.PlainText
                    wrapMode: TextEdit.WrapAnywhere
                    placeholderText: "example.com, geosite:google\ngeoip:private, 10.0.0.0/8"
                    Accessible.name: qsTr("Sites, lists and networks for the rule")
                    color: Theme.textPrimary
                    placeholderTextColor: Theme.textSecondary
                    selectionColor: Theme.primary
                    selectedTextColor: Theme.background
                    font.pixelSize: Theme.fontLabel
                    padding: Theme.spacingMedium
                    onTextChanged: ruleDialog.error = ""
                    background: Rectangle {
                        radius: Theme.radiusMedium
                        color: Theme.surfaceElevated
                        border.width: 1
                        border.color: matcherInput.activeFocus ? Theme.primary : Theme.outline
                    }
                }
            }
            AppSwitch {
                id: subdomainSwitch
                objectName: "routingRuleSubdomains"
                padding: 0
                enabled: !ruleDialog.incomplete
                text: qsTr("Include subdomains")
                onToggled: matcherInput.text = page.withSubdomains(matcherInput.text, checked)
            }
            Label {
                objectName: "routingRuleSubdomainsHint"
                Layout.fillWidth: true
                text: subdomainSwitch.checked ? qsTr("example.com also covers www.example.com.")
                                              : qsTr("Only example.com itself, without www.example.com.")
                color: Theme.textPrimary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            Label {
                Layout.fillWidth: true
                text: qsTr("Separate entries with commas or line breaks, each regexp: pattern on its own line. You can also use domain:site (with subdomains), full:site (without), keyword:text, geosite:list, geoip:country and IPv4/IPv6 networks.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            Label {
                objectName: "routingRuleScope"
                Layout.fillWidth: true
                text: page.available && page.routingRules.nativeTunnel && actionBox.currentIndex === 2
                          && networkBox.currentIndex > 0
                    ? qsTr("The transport choice limits IP blocks. DNS name blocks apply to TCP and UDP.")
                    : networkBox.currentIndex === 1 ? qsTr("The rule covers TCP only, on every port and for every app.")
                    : networkBox.currentIndex === 2 ? qsTr("The rule covers UDP only (including QUIC), on every port and for every app.")
                    : qsTr("The rule covers TCP and UDP, every port and every app.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            Label {
                objectName: "routingRuleNetworkHint"
                Layout.fillWidth: true
                visible: page.networkChoice && networkBox.currentIndex !== 0 && actionBox.currentIndex !== 2
                text: qsTr("WireGuard and AmneziaWG can limit only Block rules to TCP or UDP. With them, this rule stops the VPN from connecting; it works with VLESS, VMess, Trojan and Shadowsocks.")
                color: page.available && page.routingRules.nativeTunnel ? Theme.warning : Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            Label {
                objectName: "routingRuleDialogError"
                Layout.fillWidth: true
                text: ruleDialog.incomplete
                    ? qsTr("The editor could not load the complete rule. Saving is disabled to keep the original rule intact.")
                    : page.errorText(ruleDialog.error)
                visible: text.length > 0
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
                    objectName: "routingRuleCancel"
                    text: qsTr("Cancel")
                    onClicked: ruleDialog.close()
                }
                AppButton {
                    id: saveRuleButton
                    objectName: "routingRuleSave"
                    text: ruleDialog.editingIndex >= 0 ? qsTr("Save rule") : qsTr("Add rule")
                    enabled: page.available && !ruleDialog.incomplete && matcherInput.text.trim().length > 0
                    highlighted: enabled
                    onClicked: {
                        if (!enabled) return
                        const action = ["proxy", "direct", "block"][actionBox.currentIndex]
                        const network = page.networkValues[networkBox.currentIndex]
                        const matchers = subdomainSwitch.checked ? matcherInput.text : page.exactSites(matcherInput.text)
                        let result = ruleDialog.editingIndex >= 0
                            ? page.routingRules.updateRule(ruleDialog.editingIndex, action, matchers, network)
                            : page.routingRules.addRule(action, matchers, network, ruleName.text)
                        if (result.length === 0 && ruleDialog.editingIndex >= 0 && ruleName.text.trim() !== ruleDialog.originalName)
                            result = page.routingRules.renameRule(ruleDialog.editingIndex, ruleName.text)
                        ruleDialog.error = result
                        if (result.length === 0) {
                            page.act("")
                            page.notice = ruleDialog.editingIndex >= 0 ? qsTr("Rule %1 saved.").arg(ruleDialog.editingIndex + 1)
                                : qsTr("Rule added at the end of the list. Move it up if it should be checked earlier.")
                            // Its page, without scrolling the message above out of sight.
                            if (ruleDialog.editingIndex < 0 && page.shownRules.length > 0
                                    && page.shownRules[page.shownRules.length - 1].index === page.allRules.length - 1)
                                page.wantedPage = page.pageCount - 1
                            ruleDialog.close()
                        }
                    }
                }
            }
        }
    }

    // A rule's name only: what it matches stays as it is.
    AppDialog {
        id: renameDialog
        objectName: "routingRuleRenameDialog"
        property int ruleIndex: -1
        property string error: ""
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(page.width - 2 * Theme.spacingLarge, 420)
        modal: true
        title: qsTr("Rename rule %1").arg(ruleIndex + 1)
        onOpened: renameField.forceActiveFocus()
        function save() {
            renameDialog.error = page.routingRules.renameRule(renameDialog.ruleIndex, renameField.text)
            if (renameDialog.error.length === 0) renameDialog.close()
        }
        contentItem: ColumnLayout {
            spacing: Theme.spacingSmall
            RuleNameField {
                id: renameField
                objectName: "routingRuleRenameField"
                Layout.fillWidth: true
                onTextChanged: renameDialog.error = ""
                onAccepted: renameDialog.save()
            }
            Label {
                Layout.fillWidth: true
                text: qsTr("An empty name shows the rule by its entries.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            Label {
                objectName: "routingRuleRenameError"
                Layout.fillWidth: true
                visible: text.length > 0
                text: page.errorText(renameDialog.error)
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
                    objectName: "routingRuleRenameCancel"
                    text: qsTr("Cancel")
                    onClicked: renameDialog.close()
                }
                AppButton {
                    objectName: "routingRuleRenameSave"
                    text: qsTr("Save")
                    highlighted: true
                    onClicked: renameDialog.save()
                }
            }
        }
    }

    // Paste an Xray config or its routing block.
    AppDialog {
        id: importDialog
        objectName: "routingRulesImportDialog"
        property string importError: ""
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(page.width - 2 * Theme.spacingLarge, 640)
        height: Math.min(page.height - 2 * Theme.spacingLarge, 520)
        modal: true
        title: qsTr("Import rules from Xray JSON")
        contentItem: ColumnLayout {
            spacing: Theme.spacingSmall
            Label {
                Layout.fillWidth: true
                text: qsTr("Paste a whole Xray config, its \"routing\" block or a \"rules\" array. The imported rules replace the current list.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            ScrollView {
                id: jsonScroll
                objectName: "routingRulesJsonScroll"
                Layout.fillWidth: true
                Layout.fillHeight: true
                contentWidth: availableWidth
                ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                TextArea {
                    id: jsonArea
                    objectName: "routingRulesJson"
                    placeholderText: qsTr("Paste an Xray config or its \"routing\" block here")
                    color: Theme.textPrimary
                    placeholderTextColor: Theme.textSecondary
                    font.family: "monospace"
                    font.pixelSize: Theme.fontCaption
                    wrapMode: TextEdit.WrapAnywhere
                    background: Rectangle {
                        radius: Theme.radiusMedium
                        color: Theme.surfaceElevated
                        border.width: 1
                        border.color: jsonArea.activeFocus ? Theme.primary : Theme.outline
                    }
                }
            }
            Label {
                Layout.fillWidth: true
                text: importDialog.importError
                visible: text.length > 0
                color: Theme.danger
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: Theme.spacingSmall
                Item { Layout.fillWidth: true }
                AppButton {
                    text: qsTr("Cancel")
                    onClicked: importDialog.close()
                }
                AppButton {
                    objectName: "routingRulesImportApply"
                    text: qsTr("Import")
                    enabled: page.available && jsonArea.text.trim().length > 0
                    highlighted: enabled
                    onClicked: {
                        const result = page.routingRules.importJson(jsonArea.text)
                        importDialog.importError = result.error === "empty" && result.skippedRules > 0
                            ? page.importResultText(result) : page.errorText(result.error)
                        if (page.finishImport(result)) importDialog.close()
                    }
                }
            }
        }
    }
}
