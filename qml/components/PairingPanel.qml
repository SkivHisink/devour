pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour
ColumnLayout {
    id: panel
    required property var applicationController
    readonly property var pairing: applicationController.devicePairing
    visible: pairing.available || pairing.busy || pairing.fingerprint.length > 0
    Label {
        id: pairingTitle
        text: qsTr("Connect a device with a code")
        font.bold: true
        Binding { target: pairingTitle.Layout; property: "fillWidth"; value: true; when: Theme.mobilePlatform }
        Binding { target: pairingTitle; property: "color"; value: Theme.textPrimary; when: Theme.mobilePlatform }
        Binding { target: pairingTitle; property: "wrapMode"; value: Text.Wrap; when: Theme.mobilePlatform }
    }
    Label {
        id: pairingInstructions
        Layout.fillWidth: true
        text: qsTr("Get a one-time code from your VPN provider and follow their confirmation instructions.")
        wrapMode: Text.WordWrap
        textFormat: Text.PlainText
        Binding { target: pairingInstructions; property: "color"; value: Theme.textSecondary; when: Theme.mobilePlatform }
    }
    TextField {
        id: code
        objectName: "devicePairingCode"
        Layout.fillWidth: true
        placeholderText: qsTr("One-time code (40 characters)")
        Binding { target: code; property: "color"; value: Theme.textPrimary; when: Theme.mobilePlatform }
        Binding { target: code; property: "placeholderTextColor"; value: Theme.textSecondary; when: Theme.mobilePlatform }
        Binding { target: code; property: "selectionColor"; value: Theme.primary; when: Theme.mobilePlatform }
        Binding { target: code; property: "selectedTextColor"; value: Theme.background; when: Theme.mobilePlatform }
        Binding { target: code; property: "padding"; value: Theme.spacingSmall; when: Theme.mobilePlatform }
        Binding { target: code; property: "font.pixelSize"; value: Theme.fontBody; when: Theme.mobilePlatform }
        property Item mobileBackground: Rectangle {
            visible: Theme.mobilePlatform
            implicitHeight: Theme.controlHeight
            radius: Theme.radiusSmall
            color: Theme.surfaceElevated
            border.width: 1
            border.color: code.activeFocus ? Theme.primary : Theme.outline
        }
        Binding { target: code; property: "background"; value: code.mobileBackground; when: Theme.mobilePlatform }
        maximumLength: 4096
        echoMode: TextInput.Password
        inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
        enabled: panel.pairing.available && !panel.pairing.busy
    }
    AppButton {
        objectName: "devicePairingBegin"
        text: qsTr("Send request")
        enabled: panel.pairing.available && !panel.pairing.busy
            && /^[A-Z0-9]{40}$/.test(code.text.replace(/[\s\-\u2011\u2013]/g, "").toUpperCase())
        onClicked: { if (panel.applicationController.beginDevicePairing(code.text)) code.clear() }
    }
    Label {
        id: pairingFingerprint
        Layout.fillWidth: true
        visible: panel.pairing.fingerprint.length > 0
        text: qsTr("Compare this verification code with your VPN provider: %1").arg(panel.pairing.fingerprint)
        textFormat: Text.PlainText
        wrapMode: Text.WordWrap
        Binding { target: pairingFingerprint; property: "color"; value: Theme.textSecondary; when: Theme.mobilePlatform }
    }
    Label {
        id: pairingError
        Layout.fillWidth: true
        visible: panel.pairing.error !== "none"
        text: qsTr("Pairing could not be completed. Check the code and confirm the request with your VPN provider, then try again.")
        textFormat: Text.PlainText
        wrapMode: Text.WordWrap
        Binding { target: pairingError; property: "color"; value: Theme.warning; when: Theme.mobilePlatform }
    }
    RowLayout {
        visible: !Theme.mobilePlatform
        AppButton {
            text: qsTr("Continue the saved request")
            enabled: panel.pairing.available && !panel.pairing.busy
            onClicked: panel.applicationController.resumeDevicePairing()
        }
        AppButton {
            objectName: !Theme.mobilePlatform ? "devicePairingPoll" : "desktopInactive_devicePairingPoll"
            text: qsTr("Check confirmation")
            enabled: panel.pairing.available && !panel.pairing.busy && panel.pairing.fingerprint.length > 0
            onClicked: panel.applicationController.pollDevicePairing()
        }
    }

    Flow {
        visible: Theme.mobilePlatform
        Layout.fillWidth: true
        spacing: Theme.spacingSmall
        AppButton {
            width: Math.min(implicitWidth, parent.width)
            text: qsTr("Continue the saved request")
            enabled: panel.pairing.available && !panel.pairing.busy
            onClicked: panel.applicationController.resumeDevicePairing()
        }
        AppButton {
            width: Math.min(implicitWidth, parent.width)
            objectName: Theme.mobilePlatform ? "devicePairingPoll" : "androidInactive_devicePairingPoll"
            text: qsTr("Check confirmation")
            enabled: panel.pairing.available && !panel.pairing.busy && panel.pairing.fingerprint.length > 0
            onClicked: panel.applicationController.pollDevicePairing()
        }
    }
    AppButton {
        objectName: "devicePairingComplete"
        text: qsTr("Finish connecting")
        enabled: panel.pairing.available && !panel.pairing.busy
            && (panel.pairing.state === "approved" || panel.pairing.state === "completion_pending")
        onClicked: panel.applicationController.completeDevicePairing()
    }
}
