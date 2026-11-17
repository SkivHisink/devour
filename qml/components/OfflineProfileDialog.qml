pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import QtQuick.Dialogs
import Devour

// Offline signed-profile import, shown as a bottom sheet over the Activation
// page.
Drawer {
    id: dialog
    required property var applicationController
    readonly property bool busy: applicationController.clientLifecycleBusy
    readonly property bool canImport: applicationController.clientCanImportProfile
    readonly property int maximumBytes: 5 * 1024 * 1024
    property bool attempted: false
    property bool requestAttempted: false
    property alias pastedText: documentInput.text
    readonly property string resultState: applicationController.clientProfileImportState
    readonly property string failureText: {
        if ((!attempted && !requestAttempted) || busy || resultState !== "failed")
            return ""
        switch (applicationController.clientProfileImportError) {
        case "too_large": return qsTr("The signed profile is too large. The limit is 5 MiB.")
        case "invalid_input": return qsTr("Choose a signed profile file or paste its complete JSON text.")
        case "unsafe_path": return qsTr("Choose a regular local file, not a network location or link.")
        case "read_failure": return qsTr("The selected file could not be read. Check its location and permissions.")
        case "not_enrolled": return qsTr("Activate this device before importing its signed profile.")
        case "trust_rejected": return qsTr("The profile was not accepted. Check its signature, device, version and validity with your operator.")
        case "agent_rejected": return qsTr("The local VPN service rejected this profile. Generate a new request for this device and current system session.")
        default: return qsTr("Offline profile operations are unavailable. Check the local VPN service and try again.")
        }
    }

    parent: Overlay.overlay
    edge: Qt.BottomEdge
    width: parent ? parent.width : 560
    height: parent ? Math.min(parent.height * 0.92, 760) : 650
    modal: true
    focus: true
    // A form, not a swipe surface: opened from its row and closed with its
    // button, so a drag that selects text never dismisses it.
    dragMargin: 0
    interactive: false
    padding: 0
    closePolicy: busy ? Popup.NoAutoClose : Popup.CloseOnEscape
    onOpened: {
        attempted = false
        requestAttempted = false
        documentInput.clear()
    }
    onClosed: documentInput.clear()

    FileDialog {
        id: profileFile
        title: qsTr("Select a signed Devour profile")
        fileMode: FileDialog.OpenFile
        nameFilters: [qsTr("JSON signed profiles (*.json)"), qsTr("All files (*)")]
        onAccepted: {
            dialog.attempted = true
            dialog.applicationController.importSignedProfileFile(selectedFile)
        }
    }

    background: Rectangle {
        color: Theme.surface
        border.color: Theme.outlineStrong
        topLeftRadius: Theme.radiusXLarge
        topRightRadius: Theme.radiusXLarge
    }

    contentItem: ColumnLayout {
        spacing: 0

        SheetHeader {
            Layout.fillWidth: true
            title: qsTr("Import signed profile")
            closeEnabled: !dialog.busy
            onCloseClicked: dialog.close()
        }

        ScrollView {
            id: scroll
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.minimumHeight: Theme.mobilePlatform ? 0 : -1
            leftPadding: Theme.spacingLarge
            rightPadding: Theme.spacingLarge
            bottomPadding: Theme.spacingLarge
            clip: true
            contentWidth: availableWidth
            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
            ColumnLayout {
                width: scroll.availableWidth
                spacing: Theme.spacingMedium
                Label {
                    Layout.fillWidth: true
                    text: qsTr("Import a signed profile issued for this activated device. Signature, identity, version and validity checks are the same as an online update. A rejected import leaves the current connection unchanged.")
                    wrapMode: Text.WordWrap
                    color: Theme.textSecondary
                }
                AppButton {
                    objectName: "chooseSignedProfileFile"
                    text: qsTr("Choose local file…")
                    enabled: dialog.canImport && !dialog.busy
                    onClicked: profileFile.open()
                }
                Label {
                    Layout.fillWidth: true
                    text: qsTr("Or paste the complete signed JSON, including text decoded from a QR code. This screen does not scan QR images.")
                    wrapMode: Text.WordWrap
                    color: Theme.textSecondary
                }
                ScrollView {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 150
                    TextArea {
                        id: documentInput
                        objectName: "signedProfileText"
                        placeholderText: qsTr("Signed profile JSON")
                        Binding { target: documentInput; property: "color"; value: Theme.textPrimary; when: Theme.mobilePlatform }
                        Binding { target: documentInput; property: "placeholderTextColor"; value: Theme.textSecondary; when: Theme.mobilePlatform }
                        Binding { target: documentInput; property: "selectionColor"; value: Theme.primary; when: Theme.mobilePlatform }
                        Binding { target: documentInput; property: "selectedTextColor"; value: Theme.background; when: Theme.mobilePlatform }
                        Binding { target: documentInput; property: "padding"; value: Theme.spacingSmall; when: Theme.mobilePlatform }
                        property Item mobileBackground: Rectangle {
                            visible: Theme.mobilePlatform
                            color: Theme.surfaceElevated
                            radius: Theme.radiusSmall
                            border.width: 1
                            border.color: documentInput.activeFocus ? Theme.primary : Theme.outline
                        }
                        Binding { target: documentInput; property: "background"; value: documentInput.mobileBackground; when: Theme.mobilePlatform }
                        enabled: !dialog.busy
                        textFormat: TextEdit.PlainText
                        wrapMode: TextEdit.WrapAnywhere
                        selectByMouse: true
                        Accessible.name: placeholderText
                        onTextChanged: dialog.attempted = false
                    }
                }
                AppButton {
                    objectName: "importSignedProfileText"
                    text: dialog.busy && dialog.resultState === "importing"
                        ? qsTr("Checking profile…") : qsTr("Check and import")
                    enabled: dialog.canImport && !dialog.busy
                        && documentInput.length > 0 && documentInput.length <= dialog.maximumBytes
                    onClicked: {
                        dialog.attempted = true
                        dialog.applicationController.importSignedProfileText(documentInput.text)
                    }
                }
                Label {
                    Layout.fillWidth: true
                    visible: documentInput.length > dialog.maximumBytes
                    text: qsTr("The pasted profile exceeds the 5 MiB limit. Choose a valid signed profile.")
                    wrapMode: Text.WordWrap
                    color: Theme.danger
                }
                Label {
                    objectName: "signedProfileImportResult"
                    Layout.fillWidth: true
                    visible: text.length > 0
                    text: dialog.failureText.length > 0 ? dialog.failureText
                        : dialog.attempted && !dialog.busy && dialog.resultState === "imported"
                            ? qsTr("The signed profile was verified and applied.") : ""
                    wrapMode: Text.WordWrap
                    color: dialog.failureText.length > 0 ? Theme.danger : Theme.textPrimary
                }
                Label {
                    Layout.fillWidth: true
                    text: qsTr("Need a new offline profile? Generate a public request, copy it and send it to your operator. It contains device identifiers and a system-session proof, but no access token or private key. A system restart requires a new request.")
                    wrapMode: Text.WordWrap
                    color: Theme.textSecondary
                }
                AppButton {
                    objectName: "prepareOfflineProfileRequest"
                    text: qsTr("Generate public request")
                    enabled: dialog.canImport && !dialog.busy
                    onClicked: {
                        dialog.requestAttempted = true
                        dialog.attempted = false
                        dialog.applicationController.prepareOfflineProfileRequest()
                    }
                }
                ScrollView {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 110
                    visible: dialog.requestAttempted
                        && dialog.applicationController.clientProfileImportRequest.length > 0
                    TextArea {
                        id: requestText
                        Binding { target: requestText; property: "color"; value: Theme.textPrimary; when: Theme.mobilePlatform }
                        Binding { target: requestText; property: "selectionColor"; value: Theme.primary; when: Theme.mobilePlatform }
                        Binding { target: requestText; property: "selectedTextColor"; value: Theme.background; when: Theme.mobilePlatform }
                        property Item mobileBackground: Rectangle { visible: Theme.mobilePlatform; color: Theme.surfaceElevated; radius: Theme.radiusSmall }
                        Binding { target: requestText; property: "background"; value: requestText.mobileBackground; when: Theme.mobilePlatform }
                        objectName: "offlineProfileRequestText"
                        readOnly: true
                        textFormat: TextEdit.PlainText
                        wrapMode: TextEdit.WrapAnywhere
                        selectByMouse: true
                        text: dialog.applicationController.clientProfileImportRequest
                        Accessible.name: qsTr("Public offline profile request")
                    }
                }
                AppButton {
                    objectName: "copyOfflineProfileRequest"
                    visible: dialog.requestAttempted && requestText.length > 0
                    enabled: !dialog.busy
                    text: qsTr("Copy public request")
                    onClicked: { requestText.selectAll(); requestText.copy(); requestText.deselect() }
                }
            }
        }
    }
}
