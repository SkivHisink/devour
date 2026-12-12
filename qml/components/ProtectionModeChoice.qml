pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// The selected value always comes from the authenticated agent reply.
// Polling changes neither the rows nor their geometry.
ColumnLayout {
    id: choice
    required property var controller
    property bool actionAttempted: false
    property bool actionRejected: false
    function applyMode(code) {
        actionAttempted = true
        actionRejected = !controller.requestProtectionMode(code)
    }
    spacing: Theme.spacingSmall

    Repeater {
        model: [
            { code: "no_blocking", title: qsTr("Do not block internet"),
                explanation: qsTr("Internet stays available when the VPN is off or reconnecting.") },
            { code: "normal", title: qsTr("Block while the VPN is on"),
                explanation: qsTr("Block leaks while connecting and using the VPN; release after a failure or restart.") },
            { code: "strict", title: qsTr("Always block (strict mode)"),
                explanation: qsTr("Without the VPN, internet is unavailable, including after restarting this computer.") }
        ]

        delegate: AbstractButton {
            id: modeRow
            required property var modelData
            readonly property bool selected: choice.controller
                && choice.controller.mode === modelData.code

            objectName: "protectionMode_" + modelData.code
            Layout.fillWidth: true
            implicitHeight: row.implicitHeight + Theme.spacingSmall * 2
            leftPadding: Theme.spacingSmall
            rightPadding: Theme.spacingSmall
            topPadding: Theme.spacingSmall
            bottomPadding: Theme.spacingSmall
            hoverEnabled: true
            text: modelData.title
            enabled: choice.controller && (modelData.code === "no_blocking"
                    ? choice.controller.disableBlockingAllowed : choice.controller.modeChangeAllowed)
                && (modelData.code === "no_blocking" || !choice.controller.safeMode)
                && (modelData.code !== "strict" || selected || choice.controller.strictModeAllowed)
            Accessible.role: Accessible.RadioButton
            Accessible.checkable: true
            Accessible.checked: selected
            Accessible.name: text
            Accessible.description: modelData.explanation
            onClicked: {
                if (modelData.code === "strict" && !selected) strictConfirmation.open()
                else choice.applyMode(modelData.code)
            }

            background: Rectangle {
                radius: Theme.radiusSmall
                color: modeRow.down ? Theme.surfaceInteractive
                    : modeRow.hovered ? Theme.surface : "transparent"
                border.width: modeRow.activeFocus ? 1 : 0
                border.color: Theme.primary
            }

            contentItem: RowLayout {
                id: row
                spacing: Theme.spacingMedium

                Rectangle {
                    Layout.alignment: Qt.AlignTop
                    Layout.topMargin: 2
                    implicitWidth: 22
                    implicitHeight: 22
                    radius: 11
                    color: "transparent"
                    border.width: 2
                    border.color: modeRow.selected ? Theme.primary : Theme.outlineStrong

                    Rectangle {
                        anchors.centerIn: parent
                        width: 10
                        height: 10
                        radius: 5
                        visible: modeRow.selected
                        color: Theme.primary
                    }
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: Theme.spacingTiny

                    Label {
                        Layout.fillWidth: true
                        text: modeRow.text
                        textFormat: Text.PlainText
                        color: Theme.textPrimary
                        font.pixelSize: Theme.fontLabel
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        objectName: "protectionModeExplanation_" + modeRow.modelData.code
                        Layout.fillWidth: true
                        text: modeRow.modelData.explanation
                        textFormat: Text.PlainText
                        color: modeRow.modelData.code === "strict" ? Theme.warning : Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                }
            }
        }
    }

    AppDialog {
        id: strictConfirmation
        objectName: "strictModeConfirmation"
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: parent && parent.width > 32 ? Math.min(440, parent.width - 32) : 440
        modal: true
        title: qsTr("Enable strict protection?")
        standardButtons: Dialog.Ok | Dialog.Cancel
        contentItem: Label {
            objectName: "strictModeConfirmationWarning"
            // Defer wrapping until the dialog has an overlay and a final width.
            text: !strictConfirmation.visible ? ""
                : qsTr("Without the VPN, internet will be blocked, including after restarting this computer. To restore access, choose another protection mode.")
                + "\n\n" + qsTr("If another VPN is running, a service failure releases blocking to keep it working.")
            textFormat: Text.PlainText
            wrapMode: Text.WordWrap
            color: Theme.textPrimary
        }
        onAccepted: choice.applyMode("strict")
    }

    Label {
        objectName: "strictModeCoexistenceWarning"
        Layout.fillWidth: true
        visible: choice.controller && choice.controller.mode === "strict"
        text: qsTr("If another VPN is running, a service failure releases blocking to keep it working.")
        textFormat: Text.PlainText
        color: Theme.warning
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }

    Label {
        objectName: "protectionModeError"
        Layout.fillWidth: true
        visible: choice.actionAttempted && choice.controller && !choice.controller.busy
            && (choice.actionRejected || choice.controller.errorMessage.length > 0)
        text: choice.actionRejected ? qsTr("Could not change protection. Try again.")
            : choice.controller ? choice.controller.errorMessage : ""
        textFormat: Text.PlainText
        color: Theme.warning
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }
}
