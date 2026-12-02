pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Dialogs
import QtQuick.Layouts
import Devour

// Additional LAN VPN tunnel, shown as a bottom sheet over the Connection
// page.
Drawer {
    id: dialog
    required property var applicationController
    // OpenVpnComponentReport (desktop): the reason a component install failed
    // and the OpenVPN already on the machine. Null where there is none.
    property var componentReport: null
    property url selectedFile: ""
    property alias routesText: routeInput.text
    property alias serverNameOverride: serverNameInput.text
    property string platformName: Qt.platform.os
    readonly property bool platformSupported:
        !Theme.mobilePlatform && platformName !== "android" && platformName !== "ios"
    enabled: platformSupported
    readonly property bool busy: applicationController.openVpnLanBusy
    readonly property string state: applicationController.openVpnLanState
    readonly property bool canConnect: platformSupported && applicationController.openVpnLanAvailable
        && applicationController.openVpnLanParentReady
        && !busy && !applicationController.openVpnLanConnected
        && !applicationController.openVpnLanCleanupRequired
        && applicationController.openVpnLanProfileInspecting !== true
        && selectedFile.toString().length > 0
        && routeInput.text.trim().length > 0 && routeInput.length <= 4096
    readonly property string statusText: {
        switch (state) {
        case "connected": return qsTr("LAN VPN connected")
        case "parent_unavailable": return qsTr("Primary VPN unavailable - LAN cannot carry traffic; check cleanup status")
        case "disconnected": return qsTr("LAN VPN disconnected")
        case "protected": return qsTr("LAN disconnected — route protection retained")
        case "cleanup_required": return qsTr("LAN cleanup required — retry disconnect")
        case "checking": return qsTr("Checking the local VPN service…")
        case "unknown": return qsTr("LAN state unknown — check the local VPN service")
        default: return qsTr("Not installed on this computer")
        }
    }
    readonly property string failureText: {
        switch (applicationController.openVpnLanError) {
        case "none": return ""
        case "unavailable": return qsTr("The OpenVPN component is unavailable. You can use the other connection types.")
        case "lan_unavailable": return qsTr("The additional tunnel component (OpenVPN) is not installed on this computer, so the Devour service cannot start a second tunnel.")
        case "primary_vpn_required":
        case "wireguard_required": return qsTr("Connect the managed primary VPN first. LAN VPN reaches its endpoint through the current healthy primary VPN, not through a direct physical-network fallback.")
        case "lan_ipc_failure": return qsTr("The LAN service response was not confirmed. Refresh status before retrying; protection has not been assumed released.")
        case "lan_idempotency_conflict":
        case "lan_busy": return qsTr("Another LAN operation is pending. Refresh status before retrying.")
        case "lan_routes_unavailable": return qsTr("The requested LAN routes cannot be installed safely. Check for overlapping networks; retained protection requires the same routes on reconnect.")
        case "lan_endpoint_unavailable": return qsTr("The OpenVPN endpoint is unavailable. Check the server address and primary network.")
        case "lan_start_failed":
        case "lan_native_unhealthy": return qsTr("OpenVPN did not establish an authenticated LAN connection. Check the server and profile.")
        case "lan_protection_failed":
        case "lan_release_failed": return qsTr("The LAN firewall operation was not confirmed. Check service status; do not assume these networks are unblocked.")
        case "unsafe_path": return qsTr("Choose a regular local file, not a network path, device or link.")
        case "read_failure": return qsTr("The selected profile could not be read safely. Select it again.")
        case "empty_profile": return qsTr("The selected profile is empty.")
        case "profile_too_large": return qsTr("The profile exceeds the 128 KiB limit.")
        case "routes_required": return qsTr("Enter at least one private IPv4 network.")
        case "routes_too_large":
        case "too_many_routes": return qsTr("Use at most 32 routes and 4096 characters.")
        case "invalid_route":
        case "non_private_route":
        case "overlapping_routes": return qsTr("Use distinct, non-overlapping canonical IPv4 CIDRs inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16. Default routes and host bits are not allowed.")
        case "external_reference":
        case "missing_inline_credentials": return qsTr("Use a self-contained .ovpn profile with inline certificates/key or supported inline PKCS#12, plus any required inline TLS-auth key. External credential files are not opened.")
        case "invalid_tls_identity": return qsTr("If an exact certificate-name check is configured, it must match including case. The optional override accepts letters, digits, dots, hyphens or underscores. Without a name, CA trust and the server certificate role are still verified.")
        case "unsupported_directive":
        case "unsupported_inline_block":
        case "invalid_policy": return qsTr("The profile contains unsupported or unsafe directives. Scripts, plugins, external files and changes to the main VPN's routes or DNS are not allowed.")
        case "lan_state_conflict": return qsTr("Recheck LAN status and finish cleanup. Retained protection permits reconnection only to the same LAN routes.")
        case "authentication_required":
        case "protocol_mismatch": return qsTr("The local VPN service could not be authenticated or uses an incompatible protocol.")
        case "cleanup_required":
        case "lan_cleanup_required":
        case "lan_recovery_failed":
        case "lan_ack_failed":
        case "protection_retained": return qsTr("LAN protection is retained. Retry disconnect until cleanup completes; release protection only when you want these networks unblocked.")
        default: return qsTr("LAN VPN could not complete the operation. Check the profile and local VPN service. The primary VPN has not been changed.")
        }
    }

    parent: Overlay.overlay
    edge: Qt.BottomEdge
    width: parent ? parent.width : 600
    height: parent ? Math.min(parent.height * 0.92, 860) : 720
    modal: true
    focus: true
    // A form, not a swipe surface: opened from its setting and closed with
    // its button, so a drag that selects text never dismisses it.
    dragMargin: 0
    interactive: false
    padding: 0
    closePolicy: Popup.CloseOnEscape
    // Android owns its single primary tunnel through VpnService.
    onVisibleChanged: { if (visible && !platformSupported) visible = false }
    onSelectedFileChanged: {
        if (platformSupported) applicationController.inspectOpenVpnLanFile(selectedFile)
    }
    onPlatformSupportedChanged: {
        if (!platformSupported) { profileFile.close(); close() }
    }
    onOpened: {
        if (!platformSupported) { close(); return }
        routeInput.text = applicationController.openVpnLanRoutes.join("\n")
        if (!applicationController.openVpnLanBusy) {
            applicationController.refreshOpenVpnLanStatus()
        }
    }
    onClosed: {
        selectedFile = ""
        routeInput.clear()
        serverNameInput.clear()
        releaseConfirmation.checked = false
    }

    FileDialog {
        id: profileFile
        title: qsTr("Choose a self-contained OpenVPN profile")
        fileMode: FileDialog.OpenFile
        nameFilters: [qsTr("OpenVPN profiles (*.ovpn)"), qsTr("All files (*)")]
        onAccepted: {
            if (!dialog.platformSupported) return
            if (dialog.selectedFile.toString() === profileFile.selectedFile.toString())
                dialog.applicationController.inspectOpenVpnLanFile(profileFile.selectedFile)
            else
                dialog.selectedFile = profileFile.selectedFile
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

        // Closing stays available while busy: closing the sheet alone does
        // not stop LAN.
        SheetHeader {
            Layout.fillWidth: true
            title: qsTr("Additional LAN VPN")
            closeObjectName: "closeOpenVpnLanDialog"
            onCloseClicked: dialog.close()
        }

        ScrollView {
            id: scroll
            Layout.fillWidth: true
            Layout.fillHeight: true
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
                    objectName: "openVpnLanPrimaryStatus"
                    Layout.fillWidth: true
                    text: qsTr("Primary VPN: %1")
                        .arg(dialog.applicationController.activeRouteSummary
                             || qsTr("not connected"))
                    textFormat: Text.PlainText
                    wrapMode: Text.WordWrap
                    color: Theme.textSecondary
                }
                Label {
                    objectName: "openVpnLanStatus"
                    Layout.fillWidth: true
                    text: dialog.statusText
                    font.bold: true
                    wrapMode: Text.WordWrap
                    color: Theme.textPrimary
                }
                // Without the component nothing below can work: say why, and
                // what to do about it, instead of a bare "not installed".
                ColumnLayout {
                    id: componentBox
                    objectName: "openVpnComponentBox"
                    Layout.fillWidth: true
                    spacing: Theme.spacingSmall
                    readonly property string componentState:
                        dialog.platformSupported ? dialog.applicationController.openVpnComponentState : "unsupported"
                    // Re-read whenever the state changes: the elevated run
                    // writes its result before it exits.
                    readonly property string failureReason:
                        dialog.platformSupported && dialog.applicationController.openVpnUnavailableReason.length > 0
                            ? dialog.applicationController.openVpnUnavailableReason
                            : componentState === "install_failed" && dialog.componentReport !== null
                                ? dialog.componentReport.lastFailureReason() : ""
                    readonly property string otherOpenVpnVersion:
                        (componentState === "missing" || componentState === "install_failed")
                            && dialog.componentReport !== null
                            && dialog.componentReport.differentOpenVpnInstalled()
                            ? dialog.componentReport.installedOpenVpnVersion() : ""
                    visible: componentState !== "installed" && componentState !== "unsupported"

                    Label {
                        Layout.fillWidth: true
                        font.bold: true
                        color: Theme.warning
                        wrapMode: Text.WordWrap
                        text: {
                            switch (componentBox.componentState) {
                            case "legacy":
                                return qsTr("An old OpenVPN %1 is installed on this computer")
                                    .arg(dialog.applicationController.openVpnLegacyVersion)
                            case "installing":
                                return qsTr("Installing the OpenVPN component...")
                            case "install_pending":
                                return qsTr("Windows is still finishing the OpenVPN installation")
                            case "install_failed":
                                return qsTr("The OpenVPN component was not installed")
                            default:
                                return qsTr("The OpenVPN component is not installed")
                            }
                        }
                    }
                    Label {
                        objectName: "openVpnComponentFailureReason"
                        Layout.fillWidth: true
                        color: Theme.textSecondary
                        wrapMode: Text.WordWrap
                        textFormat: Text.PlainText
                        text: {
                            switch (componentBox.componentState) {
                            case "legacy":
                                return qsTr("Your existing OpenVPN is kept as it is. This optional component is unavailable; you can use the other connection types.")
                            case "installing":
                                return qsTr("Confirm the Windows administrator prompt, then wait: installing OpenVPN and its network adapters takes up to a minute. The VPN service restarts once.")
                            case "install_pending":
                                return qsTr("The installer is taking longer than expected. You can keep using the app; another installation can start after Windows finishes this one.")
                            case "install_failed":
                                return qsTr("OpenVPN could not be prepared. You can use the other connection types or send a problem report from About.")
                            default:
                                return qsTr("Additional tunnels need the OpenVPN component. Installing it needs administrator approval and restarts the VPN service once, so disconnect the VPN first.")
                            }
                        }
                    }
                    RowLayout {
                        objectName: "openVpnComponentProgress"
                        Layout.fillWidth: true
                        visible: componentBox.componentState === "installing"
                        spacing: Theme.spacingSmall
                        BusyIndicator {
                            Layout.preferredWidth: 28
                            Layout.preferredHeight: 28
                            running: parent.visible
                            // Basic BusyIndicator draws with palette.dark.
                            palette.dark: Theme.primary
                        }
                        Label {
                            Layout.fillWidth: true
                            text: qsTr("Installing...")
                            color: Theme.textSecondary
                            wrapMode: Text.WordWrap
                        }
                    }
                    // A different OpenVPN belongs to its existing installation.
                    // Retain it and keep this optional component unavailable.
                    Label {
                        objectName: "openVpnOtherVersionWarning"
                        Layout.fillWidth: true
                        visible: componentBox.otherOpenVpnVersion.length > 0
                        text: qsTr("OpenVPN %1 is already installed and will be kept. You can use the other connection types.")
                            .arg(componentBox.otherOpenVpnVersion)
                        color: Theme.warning
                        wrapMode: Text.WordWrap
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        AppButton {
                            objectName: "installOpenVpnComponent"
                            visible: componentBox.otherOpenVpnVersion.length === 0
                                && (componentBox.componentState === "missing"
                                    || componentBox.componentState === "install_failed")
                            text: componentBox.otherOpenVpnVersion.length > 0
                                ? qsTr("Install OpenVPN 2.7.5")
                                : componentBox.componentState === "install_failed"
                                  ? qsTr("Try again") : qsTr("Install the component")
                            highlighted: true
                            enabled: dialog.platformSupported && !dialog.applicationController.canDisconnect
                            onClicked: {
                                if (!dialog.platformSupported) return
                                if (componentBox.otherOpenVpnVersion.length > 0) return
                                if (dialog.componentReport !== null) {
                                    dialog.componentReport.markInstallStarted()
                                }
                                dialog.applicationController.installOpenVpnComponent()
                            }
                        }
                        AppButton {
                            objectName: "openOpenVpnInstallLog"
                            visible: componentBox.componentState === "install_failed"
                                && dialog.componentReport !== null
                            text: qsTr("Open install log")
                            enabled: dialog.platformSupported
                            onClicked: { if (dialog.platformSupported) dialog.componentReport.openInstallLog() }
                        }
                        AppButton {
                            objectName: "checkOpenVpnComponent"
                            text: qsTr("Check again")
                            enabled: dialog.platformSupported
                            visible: componentBox.componentState !== "installing"
                            onClicked: { if (dialog.platformSupported) dialog.applicationController.refreshOpenVpnLanStatus() }
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: componentBox.componentState !== "legacy" && componentBox.componentState !== "installing"
                            && dialog.applicationController.canDisconnect
                        text: qsTr("Disconnect the VPN to install the component.")
                        color: Theme.textSecondary
                        wrapMode: Text.WordWrap
                    }
                }
                Label {
                    objectName: "openVpnLanParentRequirement"
                    Layout.fillWidth: true
                    text: qsTr("LAN VPN is a secondary tunnel for private IPv4 networks. The main VPN keeps the default route and DNS; only the private IPv4 networks below use the LAN tunnel. Its endpoint is reached through the current healthy primary VPN, with no fallback to the direct physical network. Stopping, replacing or switching the primary tunnel can stop LAN while retaining route protection. Reconnect the primary VPN and then LAN.")
                    wrapMode: Text.WordWrap
                    color: Theme.textSecondary
                }
                Label {
                    objectName: "openVpnLanDnsPolicy"
                    Layout.fillWidth: true
                    text: qsTr("Primary VPN DNS is preserved. Use IP addresses in the remote LAN; split-DNS and IPv6 LAN routes are not supported yet.")
                    wrapMode: Text.WordWrap
                    color: Theme.textSecondary
                }
                Label {
                    objectName: "openVpnLanActiveRoutes"
                    Layout.fillWidth: true
                    visible: dialog.applicationController.openVpnLanRoutes.length > 0
                    text: qsTr("Service routes: %1").arg(dialog.applicationController.openVpnLanRoutes.join(", "))
                    wrapMode: Text.WordWrap
                    color: Theme.textSecondary
                }
                AppButton {
                    objectName: "chooseOpenVpnLanFile"
                    text: dialog.selectedFile.toString().length > 0
                        ? qsTr("Change selected .ovpn file…") : qsTr("Choose local .ovpn file…")
                    enabled: dialog.platformSupported && dialog.applicationController.openVpnLanAvailable && !dialog.busy
                        && !dialog.applicationController.openVpnLanConnected
                    onClicked: { if (dialog.platformSupported) profileFile.open() }
                }
                Label {
                    Layout.fillWidth: true
                    visible: dialog.selectedFile.toString().length > 0
                    text: qsTr("A local profile is selected. Its contents are not displayed or saved by this app.")
                    wrapMode: Text.WordWrap
                    color: Theme.textSecondary
                }
                Label {
                    objectName: "openVpnLanServerIdentityWarning"
                    Layout.fillWidth: true
                    visible: dialog.selectedFile.toString().length > 0
                        && dialog.applicationController.openVpnLanProfileCaAndServerEkuOnly
                        && serverNameInput.text.length === 0
                    text: qsTr("This profile checks the certificate authority and server certificate role only. A server with another valid server certificate from the same authority can impersonate this VPN server. Enter the expected certificate name if you know it.")
                    wrapMode: Text.WordWrap
                    color: Theme.warning
                }
                Label {
                    text: qsTr("PRIVATE IPv4 NETWORKS (CIDR)")
                    color: Theme.textSecondary
                    font.bold: true
                }
                ScrollView {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 90
                    TextArea {
                        id: routeInput
                        objectName: "openVpnLanRoutesInput"
                        placeholderText: "192.168.50.0/24\n10.42.0.0/16"
                        textFormat: TextEdit.PlainText
                        wrapMode: TextEdit.WrapAnywhere
                        selectByMouse: true
                        enabled: dialog.platformSupported && !dialog.busy && !dialog.applicationController.openVpnLanConnected
                        Accessible.name: qsTr("Private IPv4 networks for LAN VPN")
                    }
                }
                Label {
                    Layout.fillWidth: true
                    text: qsTr("Use the remote LAN's networks, not your own local network. Overlapping local or other VPN networks may prevent access.")
                    wrapMode: Text.WordWrap
                    color: Theme.warning
                }
                TextField {
                    id: serverNameInput
                    objectName: "openVpnLanServerName"
                    Layout.fillWidth: true
                    maximumLength: 253
                    placeholderText: qsTr("Optional exact certificate name, e.g. server_ABc123")
                    enabled: dialog.platformSupported && !dialog.busy && !dialog.applicationController.openVpnLanConnected
                    selectByMouse: true
                    Accessible.name: qsTr("Optional OpenVPN server certificate name")
                }
                Label {
                    objectName: "openVpnLanCertificateNameHelp"
                    Layout.fillWidth: true
                    text: qsTr("Certificate name is optional. Leave it empty to use the profile's verification policy. CA trust and server certificate-role checks are always applied; an exact name is additionally checked when supplied by the profile or here.")
                    wrapMode: Text.WordWrap
                    color: Theme.textSecondary
                }
                Label {
                    Layout.fillWidth: true
                    text: qsTr("A strict self-contained profile is required: inline certificates/key or supported inline PKCS#12, optional inline TLS-auth/authentication, and up to four remote endpoints. Profiles are not stored: select the original file again for a new connection. Reconnect to the same LAN routes without releasing retained protection. Closing this dialog alone does not stop LAN, but the primary VPN must remain healthy.")
                    wrapMode: Text.WordWrap
                    color: Theme.textSecondary
                }
                Label {
                    objectName: "openVpnLanFailure"
                    Layout.fillWidth: true
                    visible: dialog.failureText.length > 0
                    text: dialog.failureText
                    wrapMode: Text.WordWrap
                    color: Theme.warning
                }
                RowLayout {
                    Layout.fillWidth: true
                    AppButton {
                        objectName: "connectOpenVpnLan"
                        text: dialog.busy ? qsTr("Working…") : qsTr("Connect LAN")
                        enabled: dialog.canConnect
                        highlighted: true
                        onClicked: {
                            if (dialog.platformSupported) dialog.applicationController.connectOpenVpnLanFile(
                                dialog.selectedFile, routeInput.text, serverNameInput.text)
                        }
                    }
                    AppButton {
                        objectName: "disconnectOpenVpnLan"
                        text: qsTr("Disconnect LAN")
                        enabled: dialog.platformSupported && !dialog.busy && (dialog.applicationController.openVpnLanConnected
                            || dialog.applicationController.openVpnLanCleanupRequired
                            || dialog.applicationController.openVpnLanProtectionRetained || dialog.state === "unknown")
                        onClicked: { if (dialog.platformSupported) dialog.applicationController.disconnectOpenVpnLan() }
                    }
                    AppButton {
                        objectName: "refreshOpenVpnLan"
                        text: qsTr("Refresh")
                        enabled: dialog.platformSupported && !dialog.busy
                        onClicked: { if (dialog.platformSupported) dialog.applicationController.refreshOpenVpnLanStatus() }
                    }
                }
                CheckBox {
                    id: releaseConfirmation
                    objectName: "confirmOpenVpnLanRelease"
                    Layout.fillWidth: true
                    visible: dialog.applicationController.openVpnLanProtectionRetained
                        && !dialog.applicationController.openVpnLanConnected
                    enabled: dialog.platformSupported && !dialog.busy
                    text: qsTr("I want to unblock these LAN networks after disconnection")
                }
                AppButton {
                    objectName: "releaseOpenVpnLanProtection"
                    visible: releaseConfirmation.visible
                    text: qsTr("Release LAN protection")
                    enabled: dialog.platformSupported && releaseConfirmation.checked && !dialog.busy
                        && dialog.applicationController.openVpnLanAvailable
                        && !dialog.applicationController.openVpnLanConnected
                        && !dialog.applicationController.openVpnLanCleanupRequired
                        && dialog.state !== "parent_unavailable" && dialog.state !== "unknown"
                    onClicked: {
                        if (!dialog.platformSupported) return
                        releaseConfirmation.checked = false
                        dialog.applicationController.releaseOpenVpnLanProtection()
                    }
                }
            }
        }
    }
}
