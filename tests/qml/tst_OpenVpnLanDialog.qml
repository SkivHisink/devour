import QtQuick
import QtTest
import Devour

TestCase {
    id: testCase
    name: "PrimaryParentOpenVpnLanDialog"
    when: windowShown
    width: 680
    height: 800
    visible: true

    QtObject {
        id: controller
        property bool openVpnLanAvailable: true
        property bool openVpnLanParentReady: true
        property bool openVpnLanBusy: false
        property bool openVpnLanConnected: false
        property bool openVpnLanCleanupRequired: false
        property bool openVpnLanProtectionRetained: false
        property string openVpnLanState: "disconnected"
        property string openVpnLanError: "none"
        property bool openVpnLanProfileCaAndServerEkuOnly: false
        property bool openVpnLanProfileInspecting: false
        property string openVpnComponentState: "installed"
        property string openVpnLegacyVersion: ""
        property string openVpnUnavailableReason: ""
        property bool canDisconnect: true
        property var openVpnLanRoutes: []
        property string activeProtocol: "hy2_adaptive"
        // The dialog shows only the human route label, never the code above.
        property string activeRouteSummary: "ENX-03 (Hysteria2)"
        property string connectionState: "Connected"
        property int refreshes: 0
        property int connects: 0
        property int disconnects: 0
        property int releases: 0
        property int installs: 0
        property string receivedFile: ""
        property string receivedRoutes: ""
        property string receivedName: ""
        property string inspectedFile: ""
        function inspectOpenVpnLanFile(file) { inspectedFile = file.toString() }
        function refreshOpenVpnLanStatus() { refreshes += 1 }
        function connectOpenVpnLanFile(file, routes, name) {
            connects += 1
            receivedFile = file.toString()
            receivedRoutes = routes
            receivedName = name
        }
        function disconnectOpenVpnLan() { disconnects += 1 }
        function releaseOpenVpnLanProtection() { releases += 1 }
        function installOpenVpnComponent() { installs += 1 }
    }

    OpenVpnLanDialog { id: dialog; applicationController: controller }

    QtObject {
        id: foreignComponentReport
        function differentOpenVpnInstalled() { return true }
        function installedOpenVpnVersion() { return "2.4.10-I601" }
        function lastFailureReason() { return "RB_NATIVE_PRIVATE_SENTINEL" }
        property int installs: 0
        property int logs: 0
        function markInstallStarted() { installs += 1 }
        function openInstallLog() { logs += 1 }
    }

    function init() {
        dialog.platformName = Qt.platform.os
        controller.openVpnLanAvailable = true
        controller.openVpnLanParentReady = true
        controller.openVpnLanBusy = false
        controller.openVpnLanConnected = false
        controller.openVpnLanCleanupRequired = false
        controller.openVpnLanProtectionRetained = false
        controller.openVpnLanState = "disconnected"
        controller.openVpnLanError = "none"
        controller.openVpnComponentState = "installed"
        controller.openVpnLegacyVersion = ""
        controller.openVpnUnavailableReason = ""
        controller.canDisconnect = true
        controller.openVpnLanRoutes = []
        controller.connects = 0
        controller.disconnects = 0
        controller.releases = 0
        controller.refreshes = 0
        controller.inspectedFile = ""
        controller.openVpnLanProfileCaAndServerEkuOnly = false
        controller.openVpnLanProfileInspecting = false
        controller.installs = 0
        foreignComponentReport.installs = 0
        foreignComponentReport.logs = 0
        dialog.componentReport = null
        dialog.selectedFile = ""
        dialog.routesText = ""
        dialog.serverNameOverride = ""
        findChild(dialog, "confirmOpenVpnLanRelease").checked = false
    }

    function cleanup() {
        dialog.close()
        dialog.platformName = Qt.platform.os
    }

    function test_unsupportedPlatformRejectsDirectOpenAndCallbacks_data() {
        return [{tag: "android", platform: "android"},
            {tag: "ios", platform: "ios"}]
    }

    function test_unsupportedPlatformRejectsDirectOpenAndCallbacks(data) {
        dialog.platformName = data.platform
        dialog.componentReport = foreignComponentReport
        controller.canDisconnect = false
        controller.openVpnComponentState = "install_failed"
        controller.openVpnLanProtectionRetained = true
        dialog.selectedFile = "file:///selected/test.ovpn"
        dialog.routesText = "192.168.50.0/24"
        compare(dialog.platformSupported, false)
        compare(dialog.canConnect, false)
        dialog.open()
        compare(dialog.visible, false)
        compare(dialog.opened, false)
        // A direct property assignment must also be rejected before rendering.
        dialog.visible = true
        compare(dialog.visible, false)
        for (const name of ["connectOpenVpnLan", "disconnectOpenVpnLan", "refreshOpenVpnLan",
                "releaseOpenVpnLanProtection", "installOpenVpnComponent",
                "openOpenVpnInstallLog", "checkOpenVpnComponent", "chooseOpenVpnLanFile"]) {
            const button = findChild(dialog, name)
            verify(!button.enabled, name + " must be disabled")
            button.clicked()
        }
        // Native service callbacks cannot start an action while unsupported.
        for (const state of ["checking", "connected", "protected", "unknown"]) {
            controller.openVpnLanState = state
            controller.openVpnLanConnected = state === "connected"
            controller.openVpnLanBusy = state === "checking"
        }
        compare(controller.refreshes, 0)
        compare(controller.connects, 0)
        compare(controller.disconnects, 0)
        compare(controller.releases, 0)
        compare(controller.installs, 0)
        compare(foreignComponentReport.installs, 0)
        compare(foreignComponentReport.logs, 0)
    }

    function test_platformOverrideCannotEnableMobileHost() {
        dialog.platformName = "windows"
        compare(dialog.platformSupported, !Theme.mobilePlatform)
        if (Theme.mobilePlatform) {
            dialog.open()
            compare(dialog.visible, false)
            compare(controller.refreshes, 0)
        }
    }

    function test_connectIsExplicitAndMetadataOnly() {
        const connectButton = findChild(dialog, "connectOpenVpnLan")
        verify(!connectButton.enabled)
        dialog.selectedFile = "file:///selected/test.ovpn"
        dialog.routesText = "192.168.50.0/24"
        dialog.serverNameOverride = "server_ABc123"
        verify(connectButton.enabled)
        connectButton.clicked()
        compare(controller.connects, 1)
        compare(controller.receivedFile, "file:///selected/test.ovpn")
        compare(controller.receivedRoutes, "192.168.50.0/24")
        compare(controller.receivedName, "server_ABc123")
        compare(controller.connectionState, "Connected")
        verify(findChild(dialog, "openVpnLanPrimaryStatus").text.includes("ENX-03 (Hysteria2)"))
        verify(!findChild(dialog, "openVpnLanPrimaryStatus").text.includes("hy2_adaptive"))
        controller.openVpnLanBusy = true
        verify(!connectButton.enabled)
        verify(!findChild(dialog, "disconnectOpenVpnLan").enabled)
        verify(!findChild(dialog, "chooseOpenVpnLanFile").enabled)
    }

    function test_requiresManagedPrimaryAndCertificateNameRemainsOptional() {
        dialog.selectedFile = "file:///selected/test.ovpn"
        dialog.routesText = "192.168.50.0/24"
        const connectButton = findChild(dialog, "connectOpenVpnLan")
        controller.openVpnLanParentReady = false
        verify(!connectButton.enabled)
        verify(!findChild(dialog, "openVpnLanParentRequirement").text.includes("WireGuard"))
        verify(findChild(dialog, "openVpnLanParentRequirement").text.includes("stop LAN"))
        verify(findChild(dialog, "openVpnLanDnsPolicy").text.includes("preserved"))
        controller.openVpnLanState = "parent_unavailable"
        verify(dialog.statusText.includes("cannot carry traffic"))
        controller.openVpnLanError = "primary_vpn_required"
        verify(!dialog.failureText.includes("WireGuard"))
        verify(dialog.failureText.includes("managed primary VPN"))
        verify(dialog.failureText.includes("physical-network fallback"))
        controller.openVpnLanError = "none"
        controller.openVpnLanParentReady = true
        controller.openVpnLanState = "disconnected"
        compare(dialog.serverNameOverride, "")
        verify(connectButton.enabled)
        connectButton.clicked()
        compare(controller.receivedName, "")
        verify(findChild(dialog, "openVpnLanCertificateNameHelp").text.includes("optional"))
        verify(findChild(dialog, "openVpnLanCertificateNameHelp").text.includes("always"))
    }

    function test_selectedCertWithoutExactNameWarnsAndRemainsUsable() {
        dialog.open()
        tryCompare(dialog, "opened", true)
        dialog.selectedFile = "file:///selected/test.ovpn"
        dialog.routesText = "192.168.50.0/24"
        compare(controller.inspectedFile, "file:///selected/test.ovpn")
        const warning = findChild(dialog, "openVpnLanServerIdentityWarning")
        const connectButton = findChild(dialog, "connectOpenVpnLan")
        verify(warning !== null)
        verify(!warning.visible)
        controller.openVpnLanProfileInspecting = true
        verify(!connectButton.enabled)
        controller.openVpnLanProfileCaAndServerEkuOnly = true
        controller.openVpnLanProfileInspecting = false
        verify(warning.visible)
        verify(warning.text.includes("can impersonate"))
        verify(connectButton.enabled)
        dialog.serverNameOverride = "server_ABc123"
        verify(!warning.visible)
        dialog.serverNameOverride = ""
        verify(warning.visible)
        dialog.close()
        tryCompare(controller, "inspectedFile", "")
    }

    function test_openedRefreshIsNotStackedWhileBusyAndCloseStaysAvailable() {
        controller.openVpnLanBusy = false
        dialog.open()
        tryCompare(dialog, "opened", true)
        compare(controller.refreshes, 1)
        dialog.close()
        tryCompare(dialog, "opened", false)

        controller.openVpnLanBusy = true
        controller.refreshes = 0
        dialog.open()
        tryCompare(dialog, "opened", true)
        compare(controller.refreshes, 0)
        verify(findChild(dialog, "closeOpenVpnLanDialog").enabled)
        dialog.close()
        tryCompare(dialog, "opened", false)
    }

    function test_retainedProtectionAllowsReconnectButReleaseIsExplicit() {
        dialog.selectedFile = "file:///selected/test.ovpn"
        dialog.routesText = "192.168.50.0/24"
        controller.openVpnLanProtectionRetained = true
        controller.openVpnLanState = "protected"
        verify(findChild(dialog, "connectOpenVpnLan").enabled)
        const release = findChild(dialog, "releaseOpenVpnLanProtection")
        verify(!release.enabled)
        findChild(dialog, "confirmOpenVpnLanRelease").checked = true
        verify(release.enabled)
        controller.openVpnLanCleanupRequired = true
        verify(!release.enabled)
        verify(!findChild(dialog, "connectOpenVpnLan").enabled)
        controller.openVpnLanCleanupRequired = false
        release.clicked()
        compare(controller.releases, 1)
        verify(!findChild(dialog, "confirmOpenVpnLanRelease").checked)
        controller.openVpnLanConnected = true
        verify(!release.enabled)
        verify(findChild(dialog, "disconnectOpenVpnLan").enabled)
    }

    function test_unavailableAndUnknownNeverAdvertiseConnected() {
        controller.openVpnLanAvailable = false
        controller.openVpnLanState = "unavailable"
        controller.openVpnLanError = "lan_unavailable"
        controller.openVpnComponentState = "missing"
        compare(dialog.statusText, "Not installed on this computer")
        verify(dialog.failureText.includes("not installed on this computer"))
        verify(dialog.failureText.includes("second tunnel"))
        verify(!findChild(dialog, "connectOpenVpnLan").enabled)
        controller.openVpnLanState = "unknown"
        controller.openVpnLanError = "lan_ipc_failure"
        verify(dialog.statusText.includes("unknown"))
        verify(dialog.failureText.includes("not confirmed"))
        verify(findChild(dialog, "disconnectOpenVpnLan").enabled)
        controller.openVpnLanError = "private-profile-sentinel"
        verify(!dialog.failureText.includes("private-profile-sentinel"))
    }

    function test_persistentUnavailableReasonNeedsNoGuiInstallAttempt() {
        controller.openVpnLanAvailable = false
        controller.openVpnComponentState = "install_failed"
        controller.openVpnUnavailableReason = "RB_OPENVPN_COMPONENT_UNAVAILABLE: adapter unavailable <b>plain</b>"
        controller.canDisconnect = false
        const reason = findChild(dialog, "openVpnComponentFailureReason")
        verify(reason.text.includes("other connection types"))
        verify(!reason.text.includes("RB_OPENVPN_COMPONENT_UNAVAILABLE"))
        verify(!reason.text.includes("<b>plain</b>"))
        compare(reason.textFormat, Text.PlainText)
        verify(!findChild(dialog, "connectOpenVpnLan").enabled)
        verify(findChild(dialog, "installOpenVpnComponent").enabled)
        compare(controller.connects, 0)
    }

    function test_foreignOpenVpnNeverOffersReplacement_data() {
        return [{tag: "legacy", state: "legacy"},
            {tag: "failure-with-foreign-runtime", state: "install_failed"},
            {tag: "missing-with-foreign-runtime", state: "missing"}]
    }

    function test_foreignOpenVpnNeverOffersReplacement(data) {
        controller.openVpnLanAvailable = false
        controller.openVpnComponentState = data.state
        controller.openVpnLegacyVersion = "2.4.10-I601"
        controller.canDisconnect = false
        dialog.componentReport = foreignComponentReport
        const reason = findChild(dialog, "openVpnComponentFailureReason")
        verify(!reason.text.includes("RB_NATIVE_PRIVATE_SENTINEL"))
        compare(findChild(dialog, "installOpenVpnComponent").visible, false)
        compare(findChild(dialog, "openInstalledApps"), null)
        compare(findChild(dialog, "openWindowsInstalledApps"), null)
        compare(findChild(dialog, "connectOpenVpnLan").enabled, false)
        compare(controller.connects, 0)
    }
}
