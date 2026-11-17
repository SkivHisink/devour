pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Device routing rules (ROADMAP 19): Xray-compatible, first match wins.
Page {
    id: page
    required property var applicationController
    property var routingRules: null
    readonly property bool available: Boolean(routingRules) && routingRules.available === true
    property string actionError: ""
    property int editingIndex: -1
    signal backRequested()
    signal journalRequested()

    function errorText(code) {
        if (code.startsWith("invalid:"))
            return qsTr("Not a rule: %1. Use a site (example.com), geosite:category, an IP or network, or geoip:country.").arg(code.substring(8))
        switch (code) {
        case "": return ""
        case "empty": return qsTr("Enter at least one site, network or list.")
        case "limits": return qsTr("Too many rules or entries. Remove some first.")
        case "conflict": return qsTr("Turn off the other split tunneling mode first.")
        case "capability": return qsTr("Update the VPN service to use routing rules.")
        case "admission": return qsTr("The VPN service did not accept the rules. Try again.")
        case "json": return qsTr("This is not valid JSON.")
        case "shape": return qsTr("No Xray routing rules found. Paste a config with a \"routing\" block.")
        default: return qsTr("Could not change the rules. Try again.")
        }
    }
    function actionLabel(action) {
        return action === "direct" ? qsTr("Direct") : action === "block" ? qsTr("Block") : qsTr("Via VPN")
    }
    function actionColor(action) {
        return action === "direct" ? Theme.warning : action === "block" ? Theme.danger : Theme.primary
    }
    // Wheel over the config box: the box scrolls its own text while it can,
    // then the page takes over, so the pointer never gets stuck on the box.
    function wheelOverBox(box, wheel) {
        const delta = wheel.angleDelta.y !== 0 ? wheel.angleDelta.y : wheel.pixelDelta.y
        const boxCanMove = box.contentHeight > box.height + 1
            && (delta > 0 ? !box.atYBeginning : delta < 0 ? !box.atYEnd : false)
        if (boxCanMove) {
            wheel.accepted = false
            return
        }
        const view = scroll.contentItem
        const step = wheel.pixelDelta.y !== 0 ? wheel.pixelDelta.y : wheel.angleDelta.y / 120 * 3 * Theme.fontSubtitle
        const bottom = view.originY + Math.max(0, view.contentHeight - view.height)
        view.contentY = Math.max(view.originY, Math.min(bottom, view.contentY - step))
        wheel.accepted = true
    }

    background: Rectangle { color: Theme.background }
    header: PageHeader {
        title: qsTr("Routing rules")
        subtitle: qsTr("Choose what goes through the VPN, directly or nowhere")
        onBackClicked: page.backRequested()
    }

    ScrollView {
        id: scroll
        objectName: "routingRulesScroll"
        anchors.fill: parent
        clip: true
        contentWidth: availableWidth
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
        ColumnLayout {
            width: scroll.availableWidth
            spacing: Theme.spacingSmall

            Label {
                Layout.fillWidth: true
                Layout.margins: Theme.spacingLarge
                visible: !page.available
                text: qsTr("Routing rules are not available on this platform yet.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }

            ColumnLayout {
                Layout.fillWidth: true
                visible: page.available
                spacing: Theme.spacingSmall

                ToggleRow {
                    id: rulesToggle
                    objectName: "routingRulesToggle"
                    Layout.fillWidth: true
                    text: qsTr("Use routing rules")
                    description: qsTr("Rules are checked from top to bottom; the first match decides. They replace the other split tunneling modes.")
                    checked: page.available && page.routingRules.enabled
                    onClicked: {
                        page.actionError = page.routingRules.setEnabled(rulesToggle.checked)
                        rulesToggle.checked = Qt.binding(function() { return page.available && page.routingRules.enabled })
                    }
                }
                Label {
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    visible: page.available && page.routingRules.enabled && !page.routingRules.protocolSupported
                    text: qsTr("Rules work only with VLESS, VMess, Trojan and Shadowsocks. Choose one of them in \"Protocol and routing\" or turn the rules off.")
                    color: Theme.warning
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
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.topMargin: Theme.spacingMedium
                    text: qsTr("RULES")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    font.bold: true
                    font.letterSpacing: Theme.letterSpacingWide
                }
                Repeater {
                    model: page.available ? page.routingRules.rules : []
                    // One card per rule: what it does and what it matches on
                    // top, its buttons below. The buttons never shrink below
                    // their labels, so each label is drawn exactly where its
                    // button takes the click, and they stay outlined at rest.
                    delegate: Rectangle {
                        id: ruleRow
                        required property var modelData
                        required property int index
                        objectName: "routingRuleRow" + index
                        Layout.fillWidth: true
                        Layout.leftMargin: Theme.spacingLarge
                        Layout.rightMargin: Theme.spacingLarge
                        implicitHeight: ruleLayout.implicitHeight + 2 * Theme.spacingMedium
                        radius: Theme.radiusMedium
                        color: Theme.surface
                        border.width: 1
                        border.color: Theme.outline
                        FontMetrics {
                            id: ruleMetrics
                            font.pixelSize: Theme.fontLabel
                        }
                        ColumnLayout {
                            id: ruleLayout
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.top: parent.top
                            anchors.margins: Theme.spacingMedium
                            spacing: Theme.spacingSmall
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: Theme.spacingSmall
                                Label {
                                    Layout.alignment: Qt.AlignTop
                                    Layout.preferredHeight: actionBadge.implicitHeight
                                    verticalAlignment: Text.AlignVCenter
                                    text: (ruleRow.index + 1) + "."
                                    color: Theme.textSecondary
                                    font.pixelSize: Theme.fontLabel
                                }
                                StatusBadge {
                                    id: actionBadge
                                    Layout.alignment: Qt.AlignTop
                                    showsDot: false
                                    text: page.actionLabel(ruleRow.modelData.action)
                                    accentColor: page.actionColor(ruleRow.modelData.action)
                                }
                                Label {
                                    objectName: "routingRuleText"
                                    Layout.fillWidth: true
                                    Layout.alignment: Qt.AlignTop
                                    // Centre the first line on the badge.
                                    topPadding: Math.max(0, Math.round((actionBadge.implicitHeight - ruleMetrics.height) / 2))
                                    text: ruleRow.modelData.text
                                    color: Theme.textPrimary
                                    font.pixelSize: Theme.fontLabel
                                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                    maximumLineCount: 4
                                    elide: Text.ElideRight
                                }
                            }
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: Theme.spacingSmall
                                Item { Layout.fillWidth: true }
                                AppButton {
                                    objectName: "routingRuleMoveUp"
                                    Layout.preferredWidth: Theme.controlHeight
                                    Layout.minimumWidth: Theme.controlHeight
                                    text: "↑"
                                    enabled: ruleRow.index > 0
                                    Accessible.name: qsTr("Move up")
                                    onClicked: page.actionError = page.routingRules.moveRule(ruleRow.index, ruleRow.index - 1)
                                }
                                AppButton {
                                    objectName: "routingRuleEdit"
                                    Layout.minimumWidth: implicitWidth
                                    text: qsTr("Edit")
                                    onClicked: {
                                        page.editingIndex = ruleRow.index
                                        actionBox.currentIndex = ["proxy", "direct", "block"].indexOf(ruleRow.modelData.action)
                                        matcherInput.text = ruleRow.modelData.text
                                        matcherInput.forceActiveFocus()
                                    }
                                }
                                AppButton {
                                    objectName: "routingRuleDelete"
                                    Layout.minimumWidth: implicitWidth
                                    danger: true
                                    text: qsTr("Delete")
                                    onClicked: page.actionError = page.routingRules.removeRule(ruleRow.index)
                                }
                            }
                        }
                    }
                }
                Label {
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    visible: page.available && page.routingRules.rules.length === 0
                    text: qsTr("No rules: everything follows the action below.")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }

                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    spacing: Theme.spacingSmall
                    Label {
                        Layout.fillWidth: true
                        text: qsTr("Everything else")
                        color: Theme.textPrimary
                        font.pixelSize: Theme.fontLabel
                    }
                    AppComboBox {
                        id: finalBox
                        model: [qsTr("Via VPN"), qsTr("Direct")]
                        currentIndex: page.available && page.routingRules.finalAction === "direct" ? 1 : 0
                        onActivated: function(index) {
                            page.actionError = page.routingRules.setFinalAction(index === 1 ? "direct" : "proxy")
                        }
                    }
                }

                Label {
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.topMargin: Theme.spacingMedium
                    text: page.editingIndex >= 0 ? qsTr("EDIT RULE %1").arg(page.editingIndex + 1) : qsTr("NEW RULE")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    font.bold: true
                    font.letterSpacing: Theme.letterSpacingWide
                }
                AppComboBox {
                    id: actionBox
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    model: [qsTr("Via VPN"), qsTr("Direct"), qsTr("Block")]
                }
                TextField {
                    id: matcherInput
                    objectName: "routingRuleMatchers"
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    maximumLength: 65536
                    placeholderText: "example.com, geosite:google, geoip:private, 10.0.0.0/8"
                    Accessible.name: qsTr("Sites, lists and networks for the rule")
                    color: Theme.textPrimary
                    placeholderTextColor: Theme.textSecondary
                    selectionColor: Theme.primary
                    selectedTextColor: Theme.background
                    font.pixelSize: Theme.fontLabel
                    leftPadding: Theme.spacingMedium
                    rightPadding: Theme.spacingMedium
                    onTextEdited: page.actionError = ""
                    background: Rectangle {
                        implicitHeight: Theme.controlHeight
                        radius: height / 2
                        color: Theme.surfaceElevated
                        border.width: 1
                        border.color: matcherInput.activeFocus ? Theme.primary : Theme.outline
                    }
                }
                Label {
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    text: qsTr("Separate entries with commas. A site includes its subdomains. Also: full:exact.name, keyword:text, regexp:..., geosite:list, geoip:country, IPv4/IPv6 networks.")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }
                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    spacing: Theme.spacingSmall
                    AppButton {
                        Layout.fillWidth: true
                        text: page.editingIndex >= 0 ? qsTr("Save rule") : qsTr("Add rule")
                        enabled: page.available && matcherInput.text.trim().length > 0
                        highlighted: enabled
                        onClicked: {
                            const action = ["proxy", "direct", "block"][actionBox.currentIndex]
                            page.actionError = page.editingIndex >= 0
                                ? page.routingRules.updateRule(page.editingIndex, action, matcherInput.text)
                                : page.routingRules.addRule(action, matcherInput.text)
                            if (page.actionError.length === 0) { matcherInput.text = ""; page.editingIndex = -1 }
                        }
                    }
                    AppButton {
                        visible: page.editingIndex >= 0
                        text: qsTr("Cancel")
                        onClicked: { page.editingIndex = -1; matcherInput.text = "" }
                    }
                }

                Label {
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.topMargin: Theme.spacingMedium
                    text: qsTr("XRAY FORMAT")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    font.bold: true
                    font.letterSpacing: Theme.letterSpacingWide
                }
                Item {
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    Layout.preferredHeight: 160
                    ScrollView {
                        id: jsonScroll
                        objectName: "routingRulesJsonScroll"
                        anchors.fill: parent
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
                    // Wheel only: clicks and text selection reach the box below.
                    MouseArea {
                        anchors.fill: parent
                        acceptedButtons: Qt.NoButton
                        onWheel: function(wheel) { page.wheelOverBox(jsonScroll.contentItem, wheel) }
                    }
                }
                Label {
                    id: importResult
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    visible: text.length > 0
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }
                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    spacing: Theme.spacingSmall
                    AppButton {
                        Layout.fillWidth: true
                        text: qsTr("Import")
                        enabled: page.available && jsonArea.text.trim().length > 0
                        onClicked: {
                            const result = page.routingRules.importJson(jsonArea.text)
                            page.actionError = result.error
                            importResult.text = result.error.length > 0 ? ""
                                : qsTr("Imported rules: %1. Skipped rules: %2, skipped entries: %3 (ports, protocols and other conditions are not supported).")
                                    .arg(result.count).arg(result.skippedRules).arg(result.skippedValues)
                        }
                    }
                    AppButton {
                        Layout.fillWidth: true
                        text: qsTr("Export")
                        enabled: page.available
                        onClicked: {
                            jsonArea.text = page.routingRules.exportJson()
                            jsonArea.selectAll()
                            jsonArea.copy()
                            importResult.text = qsTr("Rules copied to the clipboard.")
                        }
                    }
                }

                NavigationRow {
                    Layout.fillWidth: true
                    Layout.topMargin: Theme.spacingMedium
                    visible: page.available && page.routingRules.journalAvailable
                    iconName: "sliders"
                    text: qsTr("Traffic journal")
                    value: qsTr("See where each connection went")
                    onClicked: page.journalRequested()
                }
                Item { Layout.preferredHeight: Theme.spacingLarge }
            }
        }
    }
}
