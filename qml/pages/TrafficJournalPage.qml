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
    property string search: ""
    property string actionError: ""
    signal backRequested()

    readonly property var rows: {
        if (!available) return []
        const needle = search.trim().toLowerCase()
        return routingRules.journal.filter(function(row) {
            if (filter === "proxy" && row.outbound !== "proxy") return false
            if (filter === "direct" && row.outbound !== "direct") return false
            if (filter === "block" && row.outbound !== "block") return false
            return needle.length === 0 || row.target.toLowerCase().indexOf(needle) >= 0
                || row.destination.toLowerCase().indexOf(needle) >= 0
        })
    }

    function pathLabel(outbound) {
        return outbound === "direct" ? qsTr("Direct") : outbound === "block" ? qsTr("Blocked") : qsTr("Via VPN")
    }
    function pathColor(outbound) {
        return outbound === "direct" ? Theme.warning : outbound === "block" ? Theme.danger : Theme.primary
    }
    function ruleLabel(rule) {
        if (rule === "final") return qsTr("default action")
        if (rule === "dns") return qsTr("DNS always via VPN")
        if (rule.startsWith("u")) return qsTr("rule %1").arg(rule.substring(1))
        return rule
    }

    Component.onCompleted: if (available) routingRules.setJournalActive(true)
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
            description: qsTr("Stored only in this device's memory for 15 minutes and erased when you turn it off. Works while connected with routing rules (VLESS, VMess, Trojan, Shadowsocks).")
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
            visible: page.available && page.routingRules.journalEnabled && page.routingRules.journalError.length > 0
            text: qsTr("No data yet: connect the VPN with routing rules turned on.")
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
        TextField {
            id: searchField
            Layout.fillWidth: true
            Layout.leftMargin: Theme.spacingLarge
            Layout.rightMargin: Theme.spacingLarge
            visible: page.available
            placeholderText: qsTr("Search: site or address")
            color: Theme.textPrimary
            placeholderTextColor: Theme.textSecondary
            font.pixelSize: Theme.fontLabel
            leftPadding: Theme.spacingMedium
            rightPadding: Theme.spacingMedium
            onTextEdited: page.search = text
            background: Rectangle {
                implicitHeight: Theme.controlHeight
                radius: height / 2
                color: Theme.surfaceElevated
                border.width: 1
                border.color: searchField.activeFocus ? Theme.primary : Theme.outline
            }
        }
        Label {
            Layout.fillWidth: true
            Layout.leftMargin: Theme.spacingLarge
            Layout.rightMargin: Theme.spacingLarge
            text: page.actionError === "" ? "" : page.actionError === "added"
                ? qsTr("Rule added at the top. Reconnect the VPN to apply it.")
                : qsTr("Could not add the rule.")
            visible: text.length > 0
            color: page.actionError === "added" ? Theme.primary : Theme.danger
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }
        ListView {
            id: list
            Layout.fillWidth: true
            Layout.fillHeight: true
            visible: page.available
            clip: true
            spacing: 2
            model: page.rows
            delegate: ItemDelegate {
                id: rowDelegate
                required property var modelData
                width: list.width
                padding: Theme.spacingSmall
                leftPadding: Theme.spacingLarge
                rightPadding: Theme.spacingLarge
                background: Rectangle { color: rowDelegate.hovered ? Theme.surfaceElevated : "transparent" }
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
                        Label {
                            text: page.pathLabel(rowDelegate.modelData.outbound)
                            color: page.pathColor(rowDelegate.modelData.outbound)
                            font.pixelSize: Theme.fontCaption
                            font.bold: true
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        text: rowDelegate.modelData.time + "  " + rowDelegate.modelData.network + "  "
                            + (rowDelegate.modelData.domain.length > 0 ? rowDelegate.modelData.destination + "  " : "")
                            + page.ruleLabel(rowDelegate.modelData.rule)
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        elide: Text.ElideRight
                    }
                }
                onClicked: rowMenu.popup()
                Menu {
                    id: rowMenu
                    MenuItem {
                        text: qsTr("Always directly")
                        onTriggered: page.actionError = page.routingRules.addRuleForTarget(rowDelegate.modelData.target, "direct") === "" ? "added" : "error"
                    }
                    MenuItem {
                        text: qsTr("Always via VPN")
                        onTriggered: page.actionError = page.routingRules.addRuleForTarget(rowDelegate.modelData.target, "proxy") === "" ? "added" : "error"
                    }
                    MenuItem {
                        text: qsTr("Block")
                        onTriggered: page.actionError = page.routingRules.addRuleForTarget(rowDelegate.modelData.target, "block") === "" ? "added" : "error"
                    }
                }
            }
            Label {
                anchors.centerIn: parent
                visible: list.count === 0
                text: qsTr("No connections yet")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
            }
        }
        AppButton {
            objectName: "trafficJournalClear"
            Layout.fillWidth: true
            Layout.margins: Theme.spacingLarge
            visible: page.available
            text: qsTr("Clear the list")
            onClicked: page.routingRules.clearJournal()
        }
    }
}
