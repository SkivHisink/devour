pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Who decides the exit point. The controller owns the mode; a refused choice
// leaves the selected row where it was.
ColumnLayout {
    id: choice

    required property RouteSettings routeSettings

    spacing: Theme.spacingTiny

    Repeater {
        model: [
            { code: "automatic", title: qsTr("Automatic"),
                explanation: qsTr("Picks the fastest exit point once, when you choose this. Your provider may replace it if it fails.") },
            { code: "preferred", title: qsTr("Preferred"),
                explanation: qsTr("The exit point you pick. If it fails, the VPN continues through another one.") },
            { code: "required", title: qsTr("Required"),
                explanation: qsTr("Only the exit point you pick. If it is unavailable, the VPN waits for it. Protection settings decide whether the internet is blocked meanwhile.") }
        ]

        delegate: AppRadioButton {
            id: modeRow

            required property var modelData
            readonly property bool selected: choice.routeSettings.exitMode === modelData.code

            objectName: "exitMode_" + modelData.code
            Layout.fillWidth: true
            visible: modelData.code !== "required" || choice.routeSettings.requiredExitAvailable
            autoExclusive: false
            checkable: false
            checked: selected
            enabled: choice.routeSettings.deviceExits.busy !== true && !choice.routeSettings.choosingExit
            text: modelData.title
            Accessible.role: Accessible.RadioButton
            Accessible.checkable: true
            Accessible.checked: selected
            Accessible.name: text
            Accessible.description: modelData.explanation
            onClicked: choice.routeSettings.setExitMode(modelData.code)

            contentItem: ColumnLayout {
                spacing: 2

                Label {
                    Layout.fillWidth: true
                    leftPadding: modeRow.indicator.width + modeRow.spacing
                    text: modeRow.text
                    color: Theme.textPrimary
                    font: modeRow.font
                    wrapMode: Text.WordWrap
                    opacity: modeRow.enabled ? 1.0 : 0.45
                }
                Label {
                    objectName: "exitModeExplanation_" + modeRow.modelData.code
                    Layout.fillWidth: true
                    leftPadding: modeRow.indicator.width + modeRow.spacing
                    text: modeRow.modelData.explanation
                    textFormat: Text.PlainText
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }
            }
        }
    }

    Label {
        objectName: "exitModeRefused"
        Layout.fillWidth: true
        visible: choice.routeSettings.exitModeRefused
        text: qsTr("This exit point cannot be required with the current entry points and protocol. Set them to automatic or choose another exit point.")
        textFormat: Text.PlainText
        color: Theme.warning
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }
}
