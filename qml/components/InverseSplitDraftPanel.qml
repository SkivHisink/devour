pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Local preparation and hypothetical matching only; no routing is activated.
ColumnLayout {
    id: panel
    property var draft: null
    property string errorCode: ""
    property string previewResult: ""
    readonly property bool editable: Boolean(draft) && draft.editable === true
    readonly property bool mutationPending: Boolean(draft) && draft.mutationPending === true
    readonly property bool validDraft: editable && !mutationPending && !draft.invalidStoredDraft
    spacing: Theme.spacingSmall

    function errorText(code) {
        switch (code) {
        case "invalid": return qsTr("Enter a domain, an HTTP(S) address, an IPv4 or IPv6 address, or a CIDR network. Wildcards and system-only ranges are not supported.")
        case "duplicate": return qsTr("This destination is already in the list.")
        case "limit": return qsTr("The list is full (100 destinations). Remove a destination first.")
        case "storage": return qsTr("Could not save the inverse draft. Try again.")
        case "corrupt": return qsTr("The saved inverse draft cannot be read. Clear this list to start again.")
        default: return code.length > 0 ? qsTr("Could not change the inverse draft.") : ""
        }
    }

    function addFromField() {
        if (!validDraft) return
        errorCode = draft.addEntry(destinationInput.text)
        if (errorCode.length === 0) destinationInput.text = ""
    }

    function preview() {
        if (!validDraft) return
        previewResult = draft.previewDestination(previewInput.text)
    }

    onDraftChanged: previewResult = ""
    Connections {
        target: panel.draft || null
        function onChanged() { panel.previewResult = "" }
    }

    Label {
        Layout.fillWidth: true
        text: qsTr("Inverse split tunneling (draft)")
        color: Theme.textPrimary
        font.pixelSize: Theme.fontLabel
        font.bold: true
        wrapMode: Text.WordWrap
    }
    Label {
        objectName: "inverseSplitInactiveNotice"
        Layout.fillWidth: true
        text: qsTr("Inverse routing is not available in this version. This saved draft does not change traffic, even after reconnecting.")
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }
    Label {
        Layout.fillWidth: true
        text: qsTr("Planned rule: listed destinations would use the VPN; everything else would go directly. Domains include their subdomains. A web address adds only its host.")
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }
    Label {
        Layout.fillWidth: true
        text: qsTr("Applications are saved separately in the app draft below. Neither list is active.")
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }
    Label {
        Layout.fillWidth: true
        visible: !panel.editable
        text: qsTr("Inverse drafts are available on Windows only.")
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }
    Label {
        objectName: "inverseSplitInvalidNotice"
        Layout.fillWidth: true
        visible: panel.editable && panel.draft.invalidStoredDraft
        text: panel.errorText("corrupt")
        color: Theme.danger
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }
    TextField {
        id: destinationInput
        objectName: "inverseSplitDestinationField"
        Layout.fillWidth: true
        enabled: panel.validDraft
        maximumLength: 2049
        placeholderText: "example.com, 8.8.8.0/24, 2001:db8::/32"
        Accessible.name: qsTr("Destination for the inverse draft")
        color: Theme.textPrimary
        placeholderTextColor: Theme.textSecondary
        selectionColor: Theme.primary
        selectedTextColor: Theme.background
        font.pixelSize: Theme.fontLabel
        leftPadding: Theme.spacingMedium
        rightPadding: Theme.spacingMedium
        onTextEdited: panel.errorCode = ""
        onAccepted: panel.addFromField()
        background: Rectangle {
            implicitHeight: Theme.controlHeight
            radius: height / 2
            color: Theme.surfaceElevated
            border.width: 1
            border.color: destinationInput.activeFocus ? Theme.primary : Theme.outline
        }
    }
    AppButton {
        objectName: "inverseSplitAddButton"
        Layout.fillWidth: true
        text: qsTr("Save to inverse list")
        enabled: panel.validDraft && destinationInput.text.trim().length > 0
        onClicked: panel.addFromField()
    }
    Label {
        objectName: "inverseSplitError"
        Layout.fillWidth: true
        visible: text.length > 0
        text: panel.errorText(panel.errorCode)
        color: Theme.danger
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }
    Label {
        objectName: "inverseSplitCount"
        Layout.fillWidth: true
        text: qsTr("Saved destinations: %1").arg(panel.draft ? panel.draft.entries.length : 0)
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }
    Repeater {
        model: panel.draft ? panel.draft.entries : []
        delegate: RowLayout {
            id: destinationRow
            required property string modelData
            required property int index
            Layout.fillWidth: true
            spacing: Theme.spacingSmall
            Label {
                Layout.fillWidth: true
                text: destinationRow.modelData
                textFormat: Text.PlainText
                wrapMode: Text.WrapAnywhere
                color: Theme.textPrimary
                font.pixelSize: Theme.fontCaption
            }
            AppButton {
                objectName: "inverseSplitRemove" + destinationRow.index
                text: "×"
                flat: true
                enabled: panel.validDraft
                Accessible.name: qsTr("Remove %1").arg(destinationRow.modelData)
                onClicked: panel.errorCode = panel.draft.removeEntry(destinationRow.index)
            }
        }
    }
    AppButton {
        objectName: "inverseSplitClearButton"
        Layout.fillWidth: true
        text: qsTr("Clear inverse list")
        flat: true
        enabled: panel.editable && !panel.mutationPending && (panel.draft.entries.length > 0 || panel.draft.invalidStoredDraft)
        onClicked: {
            panel.errorCode = panel.draft.clear()
            if (panel.errorCode.length === 0) destinationInput.text = ""
        }
    }
    Label {
        Layout.fillWidth: true
        text: qsTr("Check a destination against this draft. Names and IPs are checked separately, without DNS or a connection. This does not check your current traffic or applications.")
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }
    TextField {
        id: previewInput
        objectName: "inverseSplitPreviewField"
        Layout.fillWidth: true
        enabled: panel.validDraft
        maximumLength: 2049
        placeholderText: "www.example.com"
        Accessible.name: qsTr("Destination to preview")
        color: Theme.textPrimary
        placeholderTextColor: Theme.textSecondary
        selectionColor: Theme.primary
        selectedTextColor: Theme.background
        font.pixelSize: Theme.fontLabel
        leftPadding: Theme.spacingMedium
        rightPadding: Theme.spacingMedium
        onTextChanged: panel.previewResult = ""
        onAccepted: panel.preview()
        background: Rectangle {
            implicitHeight: Theme.controlHeight
            radius: height / 2
            color: Theme.surfaceElevated
            border.width: 1
            border.color: previewInput.activeFocus ? Theme.primary : Theme.outline
        }
    }
    AppButton {
        objectName: "inverseSplitPreviewButton"
        Layout.fillWidth: true
        text: qsTr("Preview draft rule")
        enabled: panel.validDraft && previewInput.text.trim().length > 0
        onClicked: panel.preview()
    }
    Label {
        objectName: "inverseSplitPreviewResult"
        Layout.fillWidth: true
        visible: text.length > 0
        text: panel.previewResult === "vpn" ? qsTr("Draft result: would use the VPN.")
            : panel.previewResult === "direct" ? qsTr("Draft result: would go directly.")
            : panel.previewResult.length > 0 ? qsTr("Enter a single domain or IP address to preview, not a network.") : ""
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }
}
