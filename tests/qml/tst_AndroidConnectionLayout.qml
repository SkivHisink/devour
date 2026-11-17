import QtQuick
import QtQuick.Controls.Basic
import QtTest
import Devour

// Source-module offline phone-width geometry check: synthetic public metadata,
// no service, credentials, profile files or network access.
TestCase {
    id: testCase
    name: "AndroidConnectionLayout"
    width: 411
    height: 840
    readonly property bool auditEnabled: Theme.mobilePlatform
    visible: auditEnabled
    when: windowShown
    property bool captured: false

    FontLoader { id: uiFont; source: "file:///C:/Windows/Fonts/segoeui.ttf" }
    QtObject {
        id: pool
        property var keys: []
        property bool available: true
        property bool busy: false
        property string error: ""
    }
    QtObject {
        id: controller
        property var keyPool: pool
        property var entryServers: [
            { code: "enx", displayName: "ENX-01", city: "Новосибирск" },
            { code: "enx2", displayName: "ENX-02", city: "Новосибирск" },
            { code: "emx", displayName: "EMX-01", city: "Москва" },
            { code: "enx3", displayName: "ENX-03", city: "Новосибирск" }
        ]
        property string exitRegion: "pl"
        property var exits: ({ available: false })
        property bool busy: false
        property bool canDisconnect: false
        property bool poolConnectionPending: false
        property bool poolSourceActive: false
        property bool demoMode: false
        property bool clientProfileReady: true
        property string clientLifecycleState: "enrolled"
        property string openVpnUnavailableReason: ""
        property var unavailableProtocolMessages: []
        property string selectedPoolServerLabel: "Server"
        property bool openVpnLanConnected: false
        property bool openVpnLanProtectionRetained: false
        property bool openVpnLanAvailable: false
        property bool openVpnLanBusy: false
        property bool openVpnLanParentReady: false
        property bool openVpnLanCleanupRequired: false
        property string openVpnLanState: "unsupported"
        property string openVpnComponentState: "unsupported"
        property string openVpnLanError: "none"
        property string openVpnLegacyVersion: ""
        property string activeRouteSummary: ""
        property var openVpnLanRoutes: []
        property int refreshes: 0
        function refreshOpenVpnLanStatus() { refreshes += 1 }
        function setEntryPool(codes) { return true }
        function setManagedProtocolPin(code) { return true }
    }
    RouteSettings { id: route; applicationController: controller }
    ServersPage { id: servers; anchors.fill: parent; routeSettings: route }
    ConnectionPage { id: connection; anchors.fill: parent; routeSettings: route; visible: false }
    OpenVpnLanDialog { id: lan; applicationController: controller }

    function initTestCase() {
        if (!auditEnabled) {
            skip("Android geometry requires the mobile branch: scripts/android/test-qml.ps1 -Suite ConnectionLayout")
            return
        }
    }
    function init() {
        if (!auditEnabled) {
            skip("Android geometry requires the mobile branch: scripts/android/test-qml.ps1 -Suite ConnectionLayout")
            return
        }
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        servers.visible = true
        connection.visible = false
        servers.showPool = false
        servers.draftMode = "pool"
        if (uiFont.status === FontLoader.Ready) servers.font.family = uiFont.name
        verify(waitForPolish(servers.Window.window))
    }
    function cleanup() {
        if (!auditEnabled) return
        lan.close()
        lan.platformName = Qt.platform.os
        connection.platformName = Qt.platform.os
    }
    // This host-only audit may write evidence only below its live checkout/out.
    function checkedScreenshotDirectory(name) {
        verify(/^[A-Za-z0-9_.-]+$/.test(name), "Screenshot names must be basenames")
        const source = decodeURIComponent(Qt.resolvedUrl(".").toString())
            .replace(/^file:\/\/\//, "").replace(/\\/g, "/")
        const outputMarker = source.indexOf("/out/")
        const testMarker = source.indexOf("/tests/qml/")
        const marker = outputMarker >= 0 ? outputMarker : testMarker
        verify(marker > 0, "Screenshot fixture must come from the live checkout")
        const root = source.substring(0, marker).toLowerCase()
        const directory = testDriver.homeScreenshotDirectory.replace(/\\/g, "/")
        verify(directory.toLowerCase().startsWith(root + "/out/"),
            "Screenshots must stay under the live checkout/out")
        verify(!/(^|\/)\.\.?($|\/)/.test(directory), "Screenshot directory cannot traverse parents")
        return directory
    }
    function capture(item, name) {
        if (testDriver.homeScreenshotDirectory.length === 0) return
        const directory = checkedScreenshotDirectory(name)
        captured = false
        verify(waitForPolish(item.Window.window))
        verify(item.grabToImage(function(result) {
            captured = result.saveToFile(directory + "/" + name + ".png")
        }))
        tryCompare(testCase, "captured", true)
    }

    function test_poolCountNeverOverlapsButtons() {
        const count = findChild(servers, "entryPoolSelectionCount")
        const actions = findChild(servers, "entryPoolSelectionButtons")
        verify(count !== null && count.visible)
        verify(actions !== null && actions.visible)
        // This Russian count occupied the same row as both buttons on A52.
        verify(count.text.indexOf("4") >= 0)
        const countBottom = count.mapToItem(servers, 0, count.height).y
        const actionsTop = actions.mapToItem(servers, 0, 0).y
        verify(actionsTop >= countBottom, "Count label must own its complete row")
        for (const name of ["selectAllEntries", "clearAllEntries"]) {
            const button = findChild(servers, name)
            const p = button.mapToItem(servers, 0, 0)
            verify(p.x >= 0 && p.x + button.width <= servers.width)
        }
        const search = findChild(servers, "entrySearchInput")
        verify(search.placeholderTextColor !== search.color)
        verify(search.width <= servers.width)
        capture(servers, "entries-411-ru")
    }

    function test_windowsLanFormWrapsAndUsesStyledFields() {
        if (Qt.platform.os !== "windows") return
        servers.visible = false
        lan.open()
        tryCompare(lan, "opened", true)
        const help = findChild(lan, "openVpnLanParentRequirement")
        verify(help.lineCount > 1)
        verify(help.width <= lan.width - 40)
        const field = findChild(lan, "openVpnLanServerName")
        verify(field.background.color !== "#ffffff")
        verify(field.placeholderTextColor !== field.color)
        const flow = findChild(lan, "openVpnLanActions")
        for (const name of ["connectOpenVpnLan", "disconnectOpenVpnLan", "refreshOpenVpnLan"]) {
            const button = findChild(lan, name)
            verify(button.x >= 0 && button.x + button.width <= flow.width)
        }
        capture(lan.contentItem, "windows-lan-411-ru")
    }

    function test_windowsLanHasExplicitPlatformGate() {
        servers.visible = false
        connection.visible = true
        compare(connection.lanVpnSupported, !Theme.mobilePlatform)
        compare(lan.platformSupported, !Theme.mobilePlatform)
        const card = findChild(connection, "openVpnLanSetting")
        compare(card.visible, !Theme.mobilePlatform)
        // Exercise Android's branch offline as well as checking the native
        // platform default. No .ovpn chooser or LAN refresh may be offered.
        connection.platformName = "android"
        lan.platformName = "android"
        compare(connection.lanVpnSupported, false)
        compare(lan.platformSupported, false)
        compare(card.visible, false)
        verify(!card.actionEnabled)
        const before = controller.refreshes
        card.actionClicked()
        const nestedDialog = findChild(connection, "openVpnLanDialog")
        verify(nestedDialog !== null)
        nestedDialog.open()
        compare(nestedDialog.visible, false)
        lan.open()
        compare(lan.visible, false)
        compare(controller.refreshes, before)
        // Test overrides cannot enable Windows agent UI on an actual phone.
        connection.platformName = "windows"
        lan.platformName = "windows"
        compare(connection.lanVpnSupported, !Theme.mobilePlatform)
        compare(lan.platformSupported, !Theme.mobilePlatform)
        if (Theme.mobilePlatform) {
            controller.openVpnLanConnected = true
            controller.openVpnLanProtectionRetained = true
            controller.openVpnLanAvailable = true
            controller.openVpnLanState = "checking"
            compare(route.lanVpnConnected, false)
            compare(route.lanVpnProtected, false)
            compare(route.lanVpnAvailable, false)
            compare(route.lanVpnChecking, false)
            compare(route.lanVpnSummary, "")
            lan.open()
            compare(lan.visible, false)
            compare(card.visible, false)
            compare(controller.refreshes, before)
        }
    }

    function test_savedKeyActionsStayInsidePhoneWidth() {
        pool.keys = [{ serverId: "s", serverLabel: "Тестовый сервер", keyId: "1",
            label: "Имя сохранённого подключения", protocol: "vmess" }]
        servers.showPool = true
        verify(waitForPolish(servers.Window.window))
        const button = findChild(servers, "connectSavedPoolKey")
        verify(button !== null && button.visible)
        const point = button.mapToItem(servers, 0, 0)
        verify(point.x >= 0 && point.x + button.width <= servers.width)
        const add = findChild(servers, "addSavedPoolKey")
        const addPoint = add.mapToItem(servers, 0, 0)
        verify(addPoint.x >= 20, "Add key x=" + addPoint.x)
        verify(addPoint.x + add.width <= servers.width - 20,
            "Add key right=" + (addPoint.x + add.width))
        verify(addPoint.y >= 0 && addPoint.y + add.height <= servers.height,
            "Add key bottom=" + (addPoint.y + add.height))
        pool.keys = []
    }
}
