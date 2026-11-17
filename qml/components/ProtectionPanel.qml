pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

ColumnLayout {
    id: panel
    required property var controller
    property bool pauseConsent: false
    property bool releaseConsent: false
    property string consentRevision: ""
    Connections {
        target: panel.controller
        function onChanged() {
            if (panel.consentRevision !== panel.controller.consentRevision) {
                panel.pauseConsent = false
                panel.releaseConsent = false
                panel.consentRevision = panel.controller.consentRevision
            }
        }
    }
    onControllerChanged: {
        pauseConsent = false; releaseConsent = false
        consentRevision = controller ? controller.consentRevision : ""
    }
    Component.onCompleted: consentRevision = controller ? controller.consentRevision : ""
    spacing: 10
    Label {
        Layout.fillWidth: true
        text: qsTr("Connection protection")
        textFormat: Text.PlainText
        font.bold: true
    }
    Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        textFormat: Text.PlainText
        text: panel.controller.mode === "no_blocking" ? qsTr("Internet blocking is off.")
            : panel.controller.safeMode ? qsTr("Safe mode: new connections are stopped. Protection stays on.")
            : panel.controller.phase === "paused_open"
                ? qsTr("VPN is paused. Regular internet is open. %1 s left.").arg(panel.controller.remainingPauseSeconds)
                : panel.controller.protectedObserved ? qsTr("Leak blocking stays on") : qsTr("Blocking is not confirmed")
    }
    ProtectionModeChoice {
        objectName: "protectionModeChoice"
        Layout.fillWidth: true
        controller: panel.controller
    }
    CheckBox {
        objectName: "pauseProtectionConsent"
        text: qsTr("Allow regular internet during the pause")
        checked: panel.pauseConsent
        enabled: panel.controller.pauseAllowed
        onClicked: panel.pauseConsent = checked
    }
    Flow {
        Layout.fillWidth: true
        spacing: 8
        Repeater {
            model: [{seconds: 300, title: "5 минут"}, {seconds: 900, title: "15 минут"}, {seconds: 3600, title: "60 минут"}]
            delegate: Button {
                required property var modelData
                objectName: "pauseProtection" + modelData.seconds
                text: modelData.title
                enabled: panel.controller.pauseAllowed && panel.pauseConsent
                onClicked: {
                    panel.controller.requestPause(modelData.seconds, panel.pauseConsent)
                    panel.pauseConsent = false
                }
            }
        }
    }
    AppButton {
        objectName: "resumeProtectionButton"
        text: qsTr("Resume VPN")
        visible: panel.controller.phase === "paused_open"
        enabled: panel.controller.resumeAllowed
        onClicked: panel.controller.requestResume()
    }
    Label {
        Layout.fillWidth: true
        visible: panel.controller.lanRestoreRequired || panel.controller.profileExpired
        wrapMode: Text.WordWrap
        textFormat: Text.PlainText
        text: panel.controller.profileExpired ? qsTr("The original profile has expired. Get a new profile before connecting.")
            : qsTr("Reconnect the LAN: its password was not kept in memory.")
    }
    AppButton {
        objectName: "reattachProtectionButton"
        text: qsTr("Restore protection control")
        enabled: panel.controller.reattachAllowed
        onClicked: panel.controller.requestReattach()
    }
    CheckBox {
        objectName: "releaseProtectionConsent"
        text: qsTr("Lift blocking and allow regular internet")
        checked: panel.releaseConsent
        enabled: panel.controller.releaseAllowed
        onClicked: panel.releaseConsent = checked
    }
    AppButton {
        objectName: "releaseProtectionButton"
        text: qsTr("Lift blocking")
        enabled: panel.controller.releaseAllowed && panel.releaseConsent
        onClicked: { panel.controller.requestRelease(); panel.releaseConsent = false }
    }
    Label {
        Layout.fillWidth: true
        text: panel.controller.errorMessage
        visible: text.length > 0
        wrapMode: Text.WordWrap
        textFormat: Text.PlainText
    }
    AppButton {
        text: qsTr("Refresh protection status")
        enabled: !panel.controller.busy
        onClicked: panel.controller.refreshStatus()
    }
}
