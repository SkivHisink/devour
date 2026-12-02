pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// The SSH password is transient. Only the confirmed connection can install.
Drawer {
    id: dialog

    property var installer: null
    property bool sourceLocked: false
    property bool storageAvailable: true
    property bool attempted: false
    property bool cancelConfirmation: false
    readonly property bool busy: installer !== null && installer.busy
    readonly property bool awaitingHostKey: installer !== null && installer.awaitingHostKey
    readonly property bool hasDomain: domainInput.text.trim().length > 0
    readonly property bool formValid: ipInput.text.trim().length > 0
        && /^\d+$/.test(portInput.text) && Number(portInput.text) >= 1
        && Number(portInput.text) <= 65535 && loginInput.text.trim() === "root"
        && passwordInput.text.length > 0
        && (vlessChoice.checked || shadowsocksChoice.checked
            || hasDomain && (vmessChoice.checked || trojanChoice.checked))
    readonly property string stageText: {
        if (!installer) return ""
        switch (installer.stage) {
        case "connection": return qsTr("Connecting to the server…")
        case "authentication": return qsTr("Signing in over SSH…")
        case "preflight": return qsTr("Checking the server…")
        case "installation": return qsTr("Installing and checking protocols…")
        case "import": return qsTr("Saving keys securely…")
        case "complete": return installer.succeeded ? qsTr("Installation finished.") : ""
        default: return busy ? qsTr("Preparing installation…") : ""
        }
    }
    readonly property string failureText: {
        if (!attempted || !installer || installer.error.length === 0) return ""
        switch (installer.error) {
        case "cancelled": return qsTr("Installation cancelled.")
        case "host_key_rejected":
        case "host_key_mismatch":
        case "host_key_required": return qsTr("The server fingerprint was not confirmed. No password was sent.")
        case "timeout": return qsTr("The operation timed out. Check the server before trying again.")
        case "authentication_failed": return qsTr("SSH sign-in failed. Check the root login and password.")
        case "connection_failed": return qsTr("Could not connect to the SSH server. Check the IP address and port.")
        case "invalid_request": return qsTr("Check the IP address, SSH port, root login, domain and selected protocols.")
        case "preflight_failed":
        case "preflight_rejected": return qsTr("This server is not ready. Use a fresh supported Debian or Ubuntu server with the required ports free.")
        case "import_failed":
        case "storage_write_failed":
        case "catalog_rejected": return installer.remoteMayHaveChanged
            ? qsTr("The server was installed, but its keys could not be saved. Check protected storage before trying again.")
            : qsTr("Server installation or protected key storage is unavailable.")
        case "storage_unavailable":
        case "pool_unavailable": return qsTr("Server installation or protected key storage is unavailable.")
        default: return qsTr("Installation could not be completed. Check the server before starting a new attempt.")
        }
    }

    parent: Overlay.overlay
    edge: Qt.BottomEdge
    width: parent ? parent.width : 440
    height: parent ? Math.min(parent.height * 0.94, 752) : 752
    modal: true
    focus: true
    interactive: false
    dragMargin: 0
    padding: 0
    closePolicy: Popup.NoAutoClose

    function requestClose() {
        passwordInput.clear()
        if (busy) cancelConfirmation = true
        else close()
    }
    function startInstall() {
        if (!installer || busy || attempted || sourceLocked || !storageAvailable || !formValid) return
        attempted = true
        cancelConfirmation = false
        try {
            installer.start(ipInput.text.trim(), Number(portInput.text),
                loginInput.text.trim(), passwordInput.text, domainInput.text.trim(),
                vlessChoice.checked, shadowsocksChoice.checked,
                hasDomain && vmessChoice.checked, hasDomain && trojanChoice.checked)
        } finally {
            passwordInput.clear()
        }
    }
    function cancelInstall() {
        cancelConfirmation = false
        if (installer && busy) installer.cancel()
    }
    onOpened: {
        cancelConfirmation = false
        passwordInput.clear()
        if (busy) {
            attempted = true
        } else {
            if (installer) installer.reset()
            attempted = false
            ipInput.clear()
            portInput.text = "22"
            loginInput.text = "root"
            domainInput.clear()
            vlessChoice.checked = true
            shadowsocksChoice.checked = true
            vmessChoice.checked = false
            trojanChoice.checked = false
        }
    }
    onClosed: passwordInput.clear()

    Shortcut {
        sequence: "Escape"
        enabled: dialog.visible
        onActivated: dialog.requestClose()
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
            title: qsTr("Install on my server")
            closeObjectName: "closeSelfHostedInstaller"
            onCloseClicked: dialog.requestClose()
        }
        ScrollView {
            id: scroll
            objectName: "selfHostedInstallScroll"
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.minimumHeight: Theme.mobilePlatform ? 0 : -1
            leftPadding: Theme.spacingLarge
            rightPadding: Theme.spacingLarge
            bottomPadding: Theme.spacingLarge
            contentWidth: availableWidth
            contentHeight: content.implicitHeight
            clip: true
            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
            ColumnLayout {
                id: content
                width: scroll.availableWidth
                height: implicitHeight
                spacing: Theme.spacingMedium

                Label {
                    Layout.fillWidth: true
                    visible: !dialog.attempted
                    text: qsTr("Install Xray on a fresh Debian or Ubuntu server. This server is its own entry and exit, separate from your subscription.")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    visible: !dialog.attempted
                    enabled: !dialog.busy
                    spacing: Theme.spacingSmall
                    InstallField {
                        id: ipInput
                        objectName: "installerIp"
                        placeholderText: qsTr("Server IP address")
                        maximumLength: 64
                        inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        ColumnLayout {
                            Layout.preferredWidth: 106
                            Layout.fillWidth: false
                            spacing: Theme.spacingTiny
                            Label {
                                text: qsTr("SSH port")
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                            }
                            InstallField {
                                id: portInput
                                objectName: "installerSshPort"
                                placeholderText: qsTr("SSH port")
                                text: "22"
                                maximumLength: 5
                                inputMethodHints: Qt.ImhDigitsOnly
                                validator: IntValidator { bottom: 1; top: 65535 }
                            }
                        }
                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: Theme.spacingTiny
                            Label {
                                text: qsTr("SSH login")
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                            }
                            InstallField {
                                id: loginInput
                                objectName: "installerLogin"
                                placeholderText: qsTr("SSH login")
                                text: "root"
                                maximumLength: 32
                                inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                            }
                        }
                    }
                    InstallField {
                        id: passwordInput
                        objectName: "installerPassword"
                        placeholderText: qsTr("SSH password")
                        maximumLength: 1024
                        echoMode: TextInput.Password
                        inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                    }
                    Label {
                        Layout.fillWidth: true
                        text: qsTr("Root login is required. The SSH password is used only for this attempt and is not saved.")
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    InstallField {
                        id: domainInput
                        objectName: "installerDomain"
                        placeholderText: qsTr("Domain for TLS (optional)")
                        maximumLength: 253
                        inputMethodHints: Qt.ImhUrlCharactersOnly | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                        onTextChanged: {
                            if (text.trim().length === 0) {
                                vmessChoice.checked = false
                                trojanChoice.checked = false
                            }
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        text: qsTr("Protocols to install")
                        color: Theme.textPrimary
                        font.bold: true
                    }
                    InstallChoice {
                        id: vlessChoice
                        objectName: "installerVless"
                        text: qsTr("VLESS + Reality")
                        checked: true
                    }
                    InstallChoice {
                        id: shadowsocksChoice
                        objectName: "installerShadowsocks"
                        text: qsTr("Shadowsocks-2022")
                        checked: true
                    }
                    InstallChoice {
                        id: vmessChoice
                        objectName: "installerVmess"
                        text: qsTr("VMess + TLS")
                        enabled: dialog.hasDomain
                    }
                    InstallChoice {
                        id: trojanChoice
                        objectName: "installerTrojan"
                        text: qsTr("Trojan + TLS")
                        enabled: dialog.hasDomain
                    }
                    Label {
                        Layout.fillWidth: true
                        text: qsTr("VMess and Trojan require a domain pointing to this server and free port 80 for a Let's Encrypt certificate. VLESS + Reality and Shadowsocks need no domain.")
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        Layout.fillWidth: true
                        text: qsTr("Allow the selected ports in your provider's firewall: Reality 443, Shadowsocks 8388, VMess 8443, Trojan 9443. The installer does not change firewall rules.")
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: dialog.sourceLocked
                        text: qsTr("Disconnect and wait for cleanup before installing a server.")
                        color: Theme.warning
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: !dialog.installer || !dialog.storageAvailable
                        text: qsTr("Server installation or protected key storage is unavailable.")
                        color: Theme.warning
                        wrapMode: Text.WordWrap
                    }
                    AppButton {
                        objectName: "startSelfHostedInstall"
                        Layout.fillWidth: true
                        text: qsTr("Connect and install")
                        highlighted: true
                        enabled: dialog.installer !== null && dialog.storageAvailable
                            && !dialog.sourceLocked && !dialog.busy && dialog.formValid
                        onClicked: dialog.startInstall()
                    }
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    visible: dialog.attempted
                    spacing: Theme.spacingMedium
                    Label {
                        objectName: "installerStage"
                        Layout.fillWidth: true
                        visible: dialog.stageText.length > 0 && !dialog.awaitingHostKey
                        text: dialog.stageText
                        color: Theme.textPrimary
                        wrapMode: Text.WordWrap
                    }
                    BusyIndicator {
                        Layout.alignment: Qt.AlignHCenter
                        running: dialog.busy && !dialog.awaitingHostKey
                        visible: running
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        visible: dialog.awaitingHostKey
                        spacing: Theme.spacingMedium
                        Label {
                            Layout.fillWidth: true
                            text: qsTr("Confirm the server fingerprint")
                            color: Theme.textPrimary
                            font.bold: true
                            wrapMode: Text.WordWrap
                        }
                        Label {
                            objectName: "installerHostTarget"
                            Layout.fillWidth: true
                            text: dialog.installer ? dialog.installer.target : ""
                            textFormat: Text.PlainText
                            color: Theme.textPrimary
                            wrapMode: Text.WrapAnywhere
                        }
                        Label {
                            objectName: "installerHostFingerprint"
                            Layout.fillWidth: true
                            text: dialog.installer ? dialog.installer.fingerprint : ""
                            textFormat: Text.PlainText
                            color: Theme.primary
                            font.family: "Consolas"
                            font.pixelSize: Theme.fontCaption
                            wrapMode: Text.WrapAnywhere
                        }
                        Label {
                            Layout.fillWidth: true
                            text: qsTr("Compare this SHA-256 fingerprint with your server provider's console or another trusted source. Accept only if it matches. Your password has not been sent yet.")
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontCaption
                            wrapMode: Text.WordWrap
                        }
                        AppButton {
                            objectName: "acceptInstallerHostKey"
                            Layout.fillWidth: true
                            text: qsTr("Fingerprint matches — continue")
                            highlighted: true
                            onClicked: if (dialog.installer) dialog.installer.confirmHostKey(true)
                        }
                        AppButton {
                            objectName: "rejectInstallerHostKey"
                            Layout.fillWidth: true
                            text: qsTr("Reject fingerprint")
                            danger: true
                            onClicked: if (dialog.installer) dialog.installer.confirmHostKey(false)
                        }
                    }
                    Label {
                        objectName: "installerOutcome"
                        Layout.fillWidth: true
                        visible: !dialog.busy && dialog.installer
                            && (dialog.installer.succeeded || dialog.failureText.length > 0)
                        text: dialog.installer && dialog.installer.succeeded
                            ? qsTr("Server ready. Saved keys: %1. Choose a key in Saved keys to connect.").arg(dialog.installer.importedKeys)
                            : dialog.failureText
                        color: dialog.installer && dialog.installer.succeeded ? Theme.primary : Theme.danger
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        objectName: "installerPartialChanges"
                        Layout.fillWidth: true
                        visible: dialog.installer && dialog.installer.remoteMayHaveChanged
                            && !dialog.installer.succeeded
                        text: qsTr("The server may already have changed. Cancelling or losing the connection does not undo installation. Check the server before another attempt; no automatic retry is made.")
                        color: Theme.warning
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: dialog.busy && !dialog.awaitingHostKey
                        text: qsTr("This can take several minutes. Each step has a timeout. Keep this window open until the result appears.")
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    AppButton {
                        objectName: "requestInstallerCancellation"
                        Layout.fillWidth: true
                        visible: dialog.busy && !dialog.awaitingHostKey && !dialog.cancelConfirmation
                        text: qsTr("Cancel installation")
                        danger: true
                        onClicked: dialog.cancelConfirmation = true
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        visible: dialog.cancelConfirmation && dialog.busy
                        Label {
                            Layout.fillWidth: true
                            text: qsTr("Cancel this attempt? Changes already made on the server will remain.")
                            color: Theme.warning
                            wrapMode: Text.WordWrap
                        }
                        AppButton {
                            objectName: "confirmInstallerCancellation"
                            Layout.fillWidth: true
                            text: qsTr("Cancel installation")
                            danger: true
                            onClicked: dialog.cancelInstall()
                        }
                        AppButton {
                            objectName: "continueInstallerInstallation"
                            Layout.fillWidth: true
                            text: qsTr("Continue installation")
                            onClicked: dialog.cancelConfirmation = false
                        }
                    }
                }
            }
        }
    }
    component InstallField: TextField {
        id: field
        Layout.fillWidth: true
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
            border.color: field.activeFocus ? Theme.primary : Theme.outline
        }
    }
    component InstallChoice: CheckBox {
        id: choice
        Layout.fillWidth: true
        implicitHeight: Math.max(40, implicitContentHeight + topPadding + bottomPadding)
        indicator: Rectangle {
            implicitWidth: 22
            implicitHeight: 22
            x: choice.leftPadding
            y: choice.topPadding + (choice.availableHeight - height) / 2
            radius: Theme.radiusSmall
            color: choice.checked ? Theme.primary : Theme.surfaceElevated
            border.width: 2
            border.color: choice.checked ? Theme.primary : Theme.outlineStrong
            opacity: choice.enabled ? 1.0 : 0.5
            AppIcon {
                anchors.centerIn: parent
                width: 16
                height: 16
                visible: choice.checked
                name: "check"
                strokeWidth: 2.6
                color: Theme.background
            }
        }
        contentItem: Text {
            text: choice.text
            font.pixelSize: Theme.fontBody
            color: choice.enabled ? Theme.textPrimary : Theme.textSecondary
            opacity: choice.enabled ? 1.0 : 0.6
            leftPadding: choice.indicator.width + choice.spacing
            verticalAlignment: Text.AlignVCenter
            wrapMode: Text.WordWrap
        }
    }
}
