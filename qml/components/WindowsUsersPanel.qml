pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

ColumnLayout {
    id: panel
    required property var controller
    spacing: 12

    Label {
        Layout.fillWidth: true
        text: qsTr("Windows users")
        textFormat: Text.PlainText
        font.bold: true
        color: Theme.textPrimary
    }

    Label {
        Layout.fillWidth: true
        text: panel.controller ? panel.controller.message : qsTr("Windows user management is unavailable")
        textFormat: Text.PlainText
        wrapMode: Text.WordWrap
        color: Theme.textSecondary
    }

    Label {
        Layout.fillWidth: true
        visible: panel.controller && panel.controller.capabilityAvailable && !panel.controller.administrator
        text: qsTr("Only an administrator can make changes. Run the app as administrator to add or remove a user.")
        textFormat: Text.PlainText
        wrapMode: Text.WordWrap
        color: Theme.textSecondary
    }

    RowLayout {
        AppButton {
            objectName: "windowsUsersReloadButton"
            text: qsTr("Refresh the list")
            enabled: panel.controller && !panel.controller.busy
            onClicked: panel.controller.reload()
        }
        AppButton {
            objectName: "windowsUsersCancelButton"
            text: qsTr("Cancel")
            visible: panel.controller && panel.controller.pendingConfirmation
            enabled: visible && !panel.controller.busy
            onClicked: panel.controller.cancel()
        }
    }

    Repeater {
        model: panel.controller && panel.controller.capabilityAvailable && panel.controller.administrator
            ? panel.controller.users : []
        delegate: ColumnLayout {
            id: row
            required property var modelData
            required property int index
            Layout.fillWidth: true
            Label {
                objectName: "windowsUsersName" + row.index
                Layout.fillWidth: true
                text: row.modelData.displayName
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                color: Theme.textPrimary
            }
            Label {
                Layout.fillWidth: true
                text: row.modelData.sid
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                color: Theme.textSecondary
            }
            Label {
                Layout.fillWidth: true
                text: row.modelData.allowed ? qsTr("Access allowed") : qsTr("Access not allowed")
                textFormat: Text.PlainText
                color: Theme.textSecondary
            }
            RowLayout {
                AppButton {
                    objectName: "windowsUsersAllowButton" + row.index
                    text: qsTr("Allow")
                    enabled: row.modelData.canAllow
                    onClicked: if (panel.controller.requestChange(row.modelData.sid, true)) {
                        confirm.consentToken = panel.controller.confirmationToken
                        confirm.open()
                    }
                }
                AppButton {
                    objectName: "windowsUsersRemoveButton" + row.index
                    text: qsTr("Remove access")
                    enabled: row.modelData.canRemove
                    onClicked: if (panel.controller.requestChange(row.modelData.sid, false)) {
                        confirm.consentToken = panel.controller.confirmationToken
                        confirm.open()
                    }
                }
            }
        }
    }

    Label {
        Layout.fillWidth: true
        visible: panel.controller && panel.controller.capabilityAvailable && panel.controller.administrator
            && panel.controller.users.length === 0 && !panel.controller.busy
        text: qsTr("No local users found, or the list has not loaded yet.")
        textFormat: Text.PlainText
        wrapMode: Text.WordWrap
        color: Theme.textSecondary
    }

    AppDialog {
        id: confirm
        implicitWidth: 420
        width: 420
        property string consentToken: ""
        objectName: "windowsUsersConfirmation"
        title: panel.controller && panel.controller.pendingAllow
            ? qsTr("Allow this user?") : qsTr("Remove this user's access?")
        modal: true
        standardButtons: Dialog.Ok | Dialog.Cancel
        Label {
            width: 360
            text: panel.controller && panel.controller.pendingAllow
                ? qsTr("%1 will get access on this computer. The SID comes only from the local Windows user list.").arg(panel.controller.pendingDisplayName)
                : qsTr("%1 will lose access. If their VPN session is still active, the service refuses until it can clean up safely; the session is not taken over.").arg(panel.controller ? panel.controller.pendingDisplayName : "")
            textFormat: Text.PlainText
            wrapMode: Text.WordWrap
        }
        onAccepted: if (panel.controller) panel.controller.confirm(consentToken)
        onRejected: if (panel.controller) panel.controller.cancel()
    }
}
