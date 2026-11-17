pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

ColumnLayout {
    id: panel
    required property var controller
    property string acceptedRevision: ""
    property bool installConsent: false
    Connections {
        target: panel.controller
        function onChanged() {
            if (panel.acceptedRevision !== panel.controller.consentToken) {
                panel.installConsent = false
                panel.acceptedRevision = panel.controller.consentToken
            }
        }
    }
    Label { text: qsTr("Devour update"); font.bold: true }
    Label {
        objectName: "updateVersion"
        Layout.fillWidth: true
        text: panel.controller.version.length ? qsTr("Version %1").arg(panel.controller.version) : qsTr("No verified update is offered")
        textFormat: Text.PlainText; wrapMode: Text.WordWrap
    }
    Label {
        objectName: "updateNotes"
        Layout.fillWidth: true
        visible: text.length > 0
        text: panel.controller.notes
        textFormat: Text.PlainText; wrapMode: Text.WordWrap
    }
    Label {
        objectName: "updateTrustExplanation"
        Layout.fillWidth: true
        text: panel.controller.signatureExplanation
        textFormat: Text.PlainText; wrapMode: Text.WordWrap
    }
    Label {
        objectName: "updateError"
        Layout.fillWidth: true
        text: panel.controller.errorMessage
        visible: text.length > 0
        textFormat: Text.PlainText; wrapMode: Text.WordWrap
    }
    ProgressBar {
        objectName: "updateProgress"
        Layout.fillWidth: true
        visible: panel.controller.busy
        value: panel.controller.progress
    }
    RowLayout {
        AppButton {
            objectName: "updateDownloadButton"
            text: qsTr("Download the update")
            enabled: panel.controller.downloadAllowed
            onClicked: panel.controller.download()
        }
        AppButton {
            objectName: "updateCancelButton"
            text: qsTr("Cancel")
            enabled: panel.controller.busy
            onClicked: panel.controller.cancel()
        }
        AppButton {
            objectName: "updateRetryButton"
            text: qsTr("Retry")
            enabled: panel.controller.retryAllowed
            onClicked: panel.controller.retry()
        }
    }
    CheckBox {
        objectName: "updateInstallConsent"
        text: qsTr("I confirm installing with a UAC prompt; a restart may be needed")
        enabled: panel.controller.installAllowed
        checked: panel.installConsent
        onToggled: { panel.acceptedRevision = panel.controller.consentToken; panel.installConsent = checked }
    }
    AppButton {
        objectName: "updateInstallButton"
        text: qsTr("Install (administrator approval)")
        enabled: panel.controller.installAllowed && panel.installConsent
        onClicked: panel.controller.confirmInstall(panel.installConsent, panel.acceptedRevision)
    }
}
