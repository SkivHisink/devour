pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import QtQuick.Dialogs
import Devour

// Imported keys become typed fields before agent admission. Clear private input on close.
Drawer {
    id: dialog
    property var keyPool: null
    property string serverId: ""
    property string serverLabel: ""
    property bool attempted: false
    property bool imported: false
    property alias pastedText: keyInput.text
    readonly property bool nativeWireGuard: wireGuardChoice.checked
    readonly property bool credentialsSupported: keyPool !== null && keyPool.available
    readonly property bool busy: keyPool !== null && keyPool.busy
    readonly property string failureText: {
        if (!attempted || !keyPool || keyPool.error.length === 0) return ""
        switch (keyPool.error) {
        case "wg_invalid_config":
            return qsTr("The WireGuard or AmneziaWG configuration is invalid. Check its keys, addresses and endpoint.")
        case "wg_too_large":
            return qsTr("The VPN configuration is too large.")
        case "wg_sections":
            return qsTr("Use exactly one [Interface] section and one [Peer] section.")
        case "wg_multiple_peers":
            return qsTr("Configurations with multiple [Peer] sections are not supported. Export one peer for this device.")
        case "wg_commands_forbidden":
            return qsTr("PreUp, PostUp, PreDown and PostDown commands are not allowed.")
        case "wg_table_forbidden":
            return qsTr("The Table setting is not supported by saved keys.")
        case "wg_save_config_forbidden":
            return qsTr("The SaveConfig setting is not supported by saved keys.")
        case "wg_fwmark_forbidden":
            return qsTr("The FwMark setting is not supported by saved keys.")
        case "wg_unknown_field":
            return qsTr("The configuration contains an unknown setting.")
        case "wg_duplicate_field":
            return qsTr("The configuration contains a setting more than once.")
        case "wg_split_routes_unsupported":
            return qsTr("Split AllowedIPs are not supported. Use a full tunnel: 0.0.0.0/0, optionally with ::/0.")
        case "wg_dns_required":
            return qsTr("The configuration must include a DNS server.")
        case "awg_unsupported_field":
            return qsTr("This configuration uses AmneziaWG settings that this version cannot run.")
        case "awg_invalid_parameters":
            return qsTr("The AmneziaWG obfuscation settings are invalid or incomplete.")
        case "vpn_invalid_payload":
            return qsTr("The Amnezia vpn:// key is damaged or has an unsupported format.")
        case "vpn_unsupported_container":
            return qsTr("This Amnezia key does not contain a WireGuard or AmneziaWG configuration.")
        case "vpn_multiple_configs":
            return qsTr("This Amnezia key contains multiple VPN configurations. Export one WireGuard or AmneziaWG configuration.")
        case "protocol_unavailable":
            return qsTr("This protocol is unavailable on this device.")
        case "file_rejected":
            return qsTr("The file could not be read or is too large. Choose a local file.")
        case "qr_rejected":
            return qsTr("No usable VPN key was found in the QR image.")
        }
        return qsTr("The key could not be added. Check its format and the protected local storage.")
    }
    parent: Overlay.overlay
    edge: Qt.BottomEdge
    width: parent ? parent.width : 440
    height: parent ? Math.min(parent.height * 0.92, 700) : 700
    modal: true
    focus: true
    interactive: false
    dragMargin: 0
    padding: 0
    closePolicy: busy ? Popup.NoAutoClose : Popup.CloseOnEscape
    onOpened: {
        attempted = false
        imported = false
        keyInput.clear()
        metadataInput.clear()
        labelInput.clear()
        wireGuardChoice.checked = false
    }
    onClosed: {
        keyInput.clear()
        metadataInput.clear()
    }
    function addText() {
        if (!credentialsSupported || busy || keyInput.text.trim().length === 0) return
        attempted = true
        if (nativeWireGuard && metadataInput.text.trim().length === 0) return
        imported = nativeWireGuard
            ? keyPool.importWireGuardKey(keyInput.text, metadataInput.text, serverId, labelInput.text.trim())
            : keyPool.importKey(keyInput.text, serverId, labelInput.text.trim())
        if (imported) {
            keyInput.clear()
            metadataInput.clear()
        }
    }
    FileDialog {
        id: keyFile
        objectName: "poolKeyFileDialog"
        title: qsTr("Select a key file")
        fileMode: FileDialog.OpenFile
        nameFilters: [qsTr("VPN key files (*.conf *.txt)"), qsTr("All files (*)")]
        onAccepted: {
            dialog.attempted = true
            dialog.imported = dialog.keyPool.importFile(selectedFile, dialog.serverId, labelInput.text.trim())
            if (dialog.imported) {
                keyInput.clear()
                metadataInput.clear()
            }
        }
    }
    FileDialog {
        id: qrFile
        objectName: "poolQrFileDialog"
        title: qsTr("Select a QR image")
        fileMode: FileDialog.OpenFile
        nameFilters: [qsTr("Images (*.png *.jpg *.jpeg *.bmp)"), qsTr("All files (*)")]
        onAccepted: {
            dialog.attempted = true
            dialog.imported = dialog.keyPool.importQrImage(selectedFile, dialog.serverId, labelInput.text.trim())
            if (dialog.imported) {
                keyInput.clear()
                metadataInput.clear()
            }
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
            title: qsTr("Add a VPN key")
            closeEnabled: !dialog.busy
            onCloseClicked: dialog.close()
        }
        ScrollView {
            id: scroll
            objectName: "poolImportScroll"
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.minimumHeight: Theme.mobilePlatform ? 0 : -1
            leftPadding: Theme.spacingLarge
            rightPadding: Theme.spacingLarge
            bottomPadding: Theme.spacingLarge
            contentWidth: availableWidth
            contentHeight: formContent.implicitHeight
            clip: true
            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
            ColumnLayout {
                id: formContent
                width: scroll.availableWidth
                height: implicitHeight
                spacing: Theme.spacingMedium
                Label {
                    Layout.fillWidth: true
                    text: dialog.serverId.length > 0
                        ? qsTr("Add another key to %1.").arg(dialog.serverLabel)
                        : qsTr("Add a key from your server or another provider.")
                    color: Theme.textPrimary
                    textFormat: Text.PlainText
                    wrapMode: Text.WordWrap
                }
                Label {
                    Layout.fillWidth: true
                    text: qsTr("This server is both entry and exit. It is never combined with your subscription servers.")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }
                TextField {
                    id: labelInput
                    objectName: "poolKeyLabel"
                    Layout.fillWidth: true
                    enabled: !dialog.busy
                    maximumLength: 80
                    placeholderText: qsTr("Name (optional)")
                    color: Theme.textPrimary
                    placeholderTextColor: Theme.textSecondary
                    selectionColor: Theme.primary
                    selectedTextColor: Theme.background
                    font.pixelSize: Theme.fontBody
                    padding: Theme.spacingSmall
                    Accessible.name: placeholderText
                    background: Rectangle {
                        implicitHeight: Theme.controlHeight
                        radius: Theme.radiusSmall
                        color: Theme.surfaceElevated
                        border.width: 1
                        border.color: labelInput.activeFocus ? Theme.primary : Theme.outline
                    }
                }
                Label {
                    objectName: "poolAcceptedFormats"
                    Layout.fillWidth: true
                    text: dialog.nativeWireGuard
                        ? qsTr("Paste this device's WireGuard configuration. Use a different peer for every device. Scripts and multi-peer files are not supported.")
                        : qsTr("Add a VLESS, VMess, Trojan, Shadowsocks or Hysteria2 link, a WireGuard/AmneziaWG .conf configuration, or an Amnezia vpn:// key. Paste text, choose a file or use a QR image.")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }
                CheckBox {
                    id: wireGuardChoice
                    objectName: "poolNativeWireGuard"
                    Layout.fillWidth: true
                    enabled: !dialog.busy
                    text: qsTr("WireGuard for an own local network")
                    implicitHeight: Math.max(40, implicitContentHeight + topPadding + bottomPadding)
                    indicator: Rectangle {
                        implicitWidth: 22
                        implicitHeight: 22
                        x: wireGuardChoice.leftPadding
                        y: wireGuardChoice.topPadding + (wireGuardChoice.availableHeight - height) / 2
                        radius: Theme.radiusSmall
                        color: wireGuardChoice.checked ? Theme.primary : Theme.surfaceElevated
                        border.width: 2
                        border.color: wireGuardChoice.checked ? Theme.primary : Theme.outlineStrong
                        opacity: wireGuardChoice.enabled ? 1.0 : 0.5
                        AppIcon {
                            anchors.centerIn: parent
                            width: 16
                            height: 16
                            visible: wireGuardChoice.checked
                            name: "check"
                            strokeWidth: 2.6
                            color: Theme.background
                        }
                    }
                    onToggled: {
                        keyInput.clear()
                        metadataInput.clear()
                        dialog.attempted = false
                        dialog.imported = false
                    }
                    contentItem: Label {
                        text: wireGuardChoice.text
                        leftPadding: wireGuardChoice.indicator.width + wireGuardChoice.spacing
                        color: Theme.textPrimary
                        font.pixelSize: Theme.fontBody
                        wrapMode: Text.WordWrap
                        verticalAlignment: Text.AlignVCenter
                    }
                }
                TextArea {
                    id: keyInput
                    objectName: "poolKeyInput"
                    Layout.fillWidth: true
                    Layout.preferredHeight: 130
                    enabled: !dialog.busy
                    wrapMode: TextEdit.WrapAnywhere
                    textFormat: TextEdit.PlainText
                    selectByMouse: true
                    inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                    placeholderText: qsTr("Paste your VPN key")
                    color: Theme.textPrimary
                    placeholderTextColor: Theme.textSecondary
                    selectionColor: Theme.primary
                    selectedTextColor: Theme.background
                    font.pixelSize: Theme.fontBody
                    padding: Theme.spacingSmall
                    Accessible.name: placeholderText
                    background: Rectangle {
                        radius: Theme.radiusSmall
                        color: Theme.surfaceElevated
                        border.width: 1
                        border.color: keyInput.activeFocus ? Theme.primary : Theme.outline
                    }
                }
                Label {
                    Layout.fillWidth: true
                    visible: dialog.nativeWireGuard
                    text: qsTr("Paste the public server settings returned by the local-network installer. These settings must match this WireGuard server.")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }
                TextArea {
                    id: metadataInput
                    objectName: "poolWireGuardMetadata"
                    Layout.fillWidth: true
                    Layout.preferredHeight: 130
                    visible: dialog.nativeWireGuard
                    enabled: !dialog.busy
                    wrapMode: TextEdit.WrapAnywhere
                    textFormat: TextEdit.PlainText
                    selectByMouse: true
                    placeholderText: qsTr("Public server settings (JSON)")
                    Accessible.name: placeholderText
                    color: Theme.textPrimary
                    placeholderTextColor: Theme.textSecondary
                    font.pixelSize: Theme.fontBody
                    padding: Theme.spacingSmall
                    onTextChanged: { if (text.length > 2048) text = text.slice(0, 2048) }
                    background: Rectangle {
                        radius: Theme.radiusSmall
                        color: Theme.surfaceElevated
                        border.width: 1
                        border.color: metadataInput.activeFocus ? Theme.primary : Theme.outline
                    }
                }
                AppButton {
                    objectName: "addPoolKey"
                    Layout.fillWidth: true
                    text: qsTr("Save key")
                    enabled: dialog.credentialsSupported && !dialog.busy && keyInput.text.trim().length > 0
                        && (!dialog.nativeWireGuard || metadataInput.text.trim().length > 0)
                    onClicked: dialog.addText()
                }
                RowLayout {
                    Layout.fillWidth: true
                    AppButton {
                        objectName: "importPoolKeyFile"
                        Layout.fillWidth: true
                        text: qsTr("From file")
                        enabled: dialog.credentialsSupported && !dialog.busy && !dialog.nativeWireGuard
                        onClicked: keyFile.open()
                    }
                    AppButton {
                        objectName: "importPoolQrFile"
                        Layout.fillWidth: true
                        text: qsTr("QR image")
                        enabled: dialog.credentialsSupported && !dialog.busy && !dialog.nativeWireGuard
                        onClicked: qrFile.open()
                    }
                }
                Label {
                    Layout.fillWidth: true
                    visible: dialog.busy
                    text: qsTr("Processing key…")
                    color: Theme.textSecondary
                    wrapMode: Text.WordWrap
                }
                Label {
                    objectName: "poolKeyImportResult"
                    Layout.fillWidth: true
                    visible: dialog.imported || dialog.failureText.length > 0
                    text: dialog.imported ? qsTr("Key saved securely.") : dialog.failureText
                    color: dialog.imported ? Theme.primary : Theme.danger
                    wrapMode: Text.WordWrap
                }
                Label {
                    Layout.fillWidth: true
                    text: Qt.platform.os === "android" || Qt.platform.os === "ios"
                        ? qsTr("Saved keys are encrypted on this device. Only use servers you trust.")
                        : qsTr("Saved keys are encrypted for your Windows user. Only use servers you trust.")
                    textFormat: Text.PlainText
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                    topPadding: Theme.spacingTiny
                    bottomPadding: Theme.spacingTiny
                }
            }
        }
    }
}
