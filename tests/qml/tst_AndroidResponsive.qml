import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import QtTest
import Devour

// Source-only, opt-in render audit. The host test controller owns only
// in-memory fixtures; no enrollment, system VPN or network operation runs.
TestCase {
    id: testCase
    name: "AndroidResponsive"
    width: 411
    height: 852
    readonly property bool auditEnabled: Theme.mobilePlatform
        && testDriver.homeScreenshotDirectory.length > 0
    visible: auditEnabled
    when: windowShown
    property var shown: null
    QtObject {
        id: numericLog
        property string snapshot: "DevourVpn code=164 event=start_accepted state=4 status=0\nDevourVpn event=316 engine=1 status=0\nDevourVpn code=169 event=platform_active state=5 status=0"
        property string state: "active"
        function refresh() {}
        function share() {}
    }
    QtObject {
        id: pool
        property bool available: true
        property bool busy: false
        property string error: ""
    }
    QtObject {
        id: liveController
        property bool online: true
        property bool busy: false
        property bool trafficCountersAvailable: true
        property bool automaticBackupAvailable: true
        property real sessionReceivedBytes: 10485760
        property real sessionSentBytes: 2097152
        property bool stopRetryAvailable: false
        property bool offlineProtected: false
        property string connectionState: "Online"
        property string protectionState: "Protected"
        property bool trafficProtected: true
        property bool demoMode: false
        property bool clientNeedsAccessKey: false
        property bool clientRecoverable: false
        property bool clientProfileReady: true
        property string clientLifecycleError: "none"
        property bool canStart: false
        property bool canRetry: false
        property bool clientLifecycleBusy: false
        property string homeActionError: ""
        property string standbyRouteSummary: ""
        property string standbyState: "Unsupported"
        property string temporaryExitRegion: ""
        property int translationRevision: 0
        property string activeRouteSummary: "ENX-01 (WireGuard)"
        property string startUnavailableReason: ""
        property string connectionProgress: ""
        property bool stopping: false
        property var updateDiscoveryController: null
        property var subscription: ({available:true, title:"Личный", unlimited:true,
            usedBytes:3221225472, deviceUsedBytes:2147483648,
            expiresAt:new Date(2027,9,17), renewAvailable:false, busy:false})
        signal connectionChanged()
        function countryName(code) { return testDriver.controller.countryName(code) }
        function flagSource(code) { return testDriver.controller.flagSource(code) }
    }
    QtObject {
        id: keyController
        property bool clientLifecycleBusy: false
        property string clientLifecycleState: "enrolled_online"
        property string clientLifecycleError: "none"
        property bool demoMode: false
        property bool clientRecoverable: false
        property bool clientNeedsAccessKey: clientLifecycleState === "unenrolled"
        property bool clientLifecycleConfigured: true
        property string clientAccountError: ""
        property bool canDisconnect: false
        property bool clientCanDeactivate: true
        property bool clientPendingDeactivation: false
        property bool clientCanSwitchAccount: true
        property bool canResetLocalKeys: false
        property var clientAccounts: [ {ordinal:1, active:true, id:"fixture-1", title:"Личный ключ на этом устройстве"},
            {ordinal:2, active:false, id:"fixture-2", title:"Другой сохранённый ключ с длинным названием"} ]
        property bool clientCanImportProfile: true
        property string clientProfileImportState: "idle"
        property string clientProfileImportError: "none"
        property string clientProfileImportRequest: ""
        property int translationRevision: 0
        property var devicePairing: ({available:true, busy:false, fingerprint:"", error:"none", state:"idle"})
        signal clientLifecycleChanged()
        function isCompleteAccessKey(value) { return false }
        function accessKeyInputGuidance(value) { return "" }
        function isAccessKeyInputRejected(value) { return false }
        function formatAccessKeyInput(value) { return value }
        function beginNewAccessKey() {}
    }
    RouteSettings {
        id: route
        applicationController: testDriver.controller
        catalogEnforced: true
        catalogReady: true
        catalogProtocols: ["wireguard", "amneziawg", "xray", "hysteria2", "openvpn"]
    }
    Rectangle { anchors.fill: parent; color: Theme.background }
    Item { id: viewport; width: testCase.width; height: testCase.height }
    Component { id: home; HomePage { applicationController: testDriver.controller; routeSettings: route } }
    Component { id: liveHome; HomePage { applicationController: liveController; routeSettings: route } }
    Component { id: keys; ActivationPage { applicationController: keyController; rootPage: true } }
    Component { id: settings; SettingsPage { applicationController: testDriver.controller; routeSettings: route } }
    Component { id: application; ApplicationSettingsPage { applicationController: testDriver.controller; androidLog: numericLog } }
    Component { id: about; AboutPage { applicationController: testDriver.controller } }
    Component { id: locations; LocationsPage { routeSettings: route } }
    Component { id: split; SplitTunnelingPage { applicationController: testDriver.controller } }
    Component { id: custom; CustomServerDialog { keyPool: pool } }
    Component { id: offline; OfflineProfileDialog { applicationController: testDriver.controller } }
    Component { id: installer; SelfHostedInstallDialog {} }
    Component { id: diagnostics; DiagnosticsReportDialog { controller: testDriver.controller.diagnosticsController } }
    Component { id: longButton; AppButton { text: "Продолжить сохранённый запрос подключения"; width: 150 } }
    Component { id: combo; AppComboBox { width: 260; model: ["Очень длинное название протокола соединения", "WireGuard"]; } }

    function initTestCase() {
        if (!auditEnabled) {
            skip("Android render audit requires the mobile branch and DEVOUR_HOME_SCREENSHOT_DIR: scripts/android/test-qml.ps1")
            return
        }
        const window = testCase.Window.window
        window.width = testCase.width
        window.height = testCase.height
    }
    function init() {
        if (!auditEnabled) {
            skip("Android render audit requires the mobile branch and DEVOUR_HOME_SCREENSHOT_DIR: scripts/android/test-qml.ps1")
            return
        }
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop|Cannot assign)/)
        testDriver.reset()
        keyController.clientLifecycleState = "enrolled_online"
        testDriver.startLifecycle()
        tryCompare(testDriver.controller, "clientProfileReady", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        testDriver.setProtectionIdleFixture()
    }
    function cleanup() {
        if (!auditEnabled) return
        if (shown) { if (shown.close) shown.close(); shown.destroy(); shown = null }
        if (testDriver.controller.canDisconnect) testDriver.controller.stop()
        testCase.height = 852
        testCase.Window.window.height = 852
        wait(20)
    }
    function cleanupTestCase() { if (auditEnabled) testDriver.shutdown() }
    function show(component) {
        shown = component.createObject(viewport)
        verify(shown !== null)
        if (shown.open) shown.open()
        else { shown.width = 411; shown.height = testCase.height }
        wait(180)
        return shown
    }
    function assertTextFits(item) {
        if (!item || item.visible === false) return
        if (item.text !== undefined && item.wrapMode !== undefined
                && item.readOnly === undefined && item.text.length > 0
                && item.width > 0) {
            verify(item.paintedWidth === undefined || item.paintedWidth <= item.width + 2,
                "Text exceeds width: " + item.objectName + " " + item.text)
            verify(item.paintedHeight === undefined || item.paintedHeight <= item.height + 2,
                "Text exceeds height: " + item.objectName + " " + item.text
                    + " height=" + item.height + " painted=" + item.paintedHeight + " width=" + item.width)
        }
        if (item.closeEnabled !== undefined && item.closeObjectName !== undefined) {
            verify(item.height >= item.implicitHeight - 1,
                "Sheet header was shrunk below its title/close controls")
        }
        const children = item.children || []
        for (let i = 0; i < children.length; ++i) assertTextFits(children[i])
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
    function save(name, item) {
        checkedScreenshotDirectory(name)
        wait(180)
        assertTextFits(item || shown)
        verify(testDriver.saveHomeScreenshot(testCase.Window.window, name + ".png"))
    }
    function test_pages_data() {
        return [ {tag:"home-ready", component:home}, {tag:"keys-activated", component:keys},
            {tag:"settings", component:settings}, {tag:"application", component:application},
            {tag:"about", component:about}, {tag:"locations", component:locations},
            {tag:"split-unavailable", component:split} ]
    }
    function test_pages(data) { show(data.component); save(data.tag) }
    function test_activationAndMethods() {
        testDriver.setPairingUnenrolledFixture()
        keyController.clientLifecycleState = "unenrolled"
        const page = show(keys)
        verify(findChild(page, "accessKeyField").visible)
        save("keys-empty")
        page.openOtherMethods()
        wait(180)
        save("keys-other-methods", findChild(page, "otherConnectionMethodsPopup").contentItem)
    }
    function test_activatedSavedKeysDoNotOverlapIndicators() {
        const page = show(keys)
        page.openOtherMethods()
        wait(180)
        const popup = findChild(page, "otherConnectionMethodsPopup")
        const secondKey = findChild(popup.contentItem, "key_2")
        verify(secondKey !== null)
        verify(secondKey.contentItem.rightPadding >= secondKey.indicator.width)
        save("keys-activated-other-methods", popup.contentItem)
    }
    function test_dialogs_data() {
        return [ {tag:"custom-server",component:custom}, {tag:"offline-profile",component:offline},
            {tag:"self-hosted",component:installer}, {tag:"diagnostics",component:diagnostics} ]
    }
    function test_dialogs(data) {
        show(data.component)
        save(data.tag, shown.contentItem)
        const scroll = findScroll(shown.contentItem)
        if (scroll && scroll.contentItem && scroll.contentItem.contentY !== undefined) {
            scroll.contentItem.contentY = Math.max(0, scroll.contentHeight - scroll.availableHeight)
            save(data.tag + "-bottom", shown.contentItem)
        }
    }
    function findScroll(item) {
        if (item.contentHeight !== undefined && item.availableWidth !== undefined) return item
        const children = item.children || []
        for (let i=0; i<children.length; ++i) {
            const result = findScroll(children[i]); if (result) return result
        }
        return null
    }
    function test_androidSettingsAndLog() {
        const page = show(application)
        compare(findChild(page, "launchAtSignInRow").visible, false)
        compare(findChild(page, "startInTrayRow").visible, false)
        compare(findChild(page, "diagnosticsLogRow").visible, false)
        compare(findChild(page, "protectionPanel").visible, false)
        const row = findChild(page, "androidDiagnosticLogRow")
        verify(row.visible)
        row.clicked()
        const log = findChild(page, "androidDiagnosticLogDialog")
        tryCompare(log, "visible", true)
        verify(findChild(log.contentItem, "androidDiagnosticLogText").readOnly)
        save("android-log-viewer", log.contentItem)
        log.close()
    }
    function test_androidLanguageChoice() {
        // main.cpp exposes androidLanguagePreference; the page also takes one directly.
        const language = { "language": "" }
        const page = show(application)
        page.languagePreference = language
        const label = findChild(page, "languageSectionLabel")
        const choice = findChild(page, "languageComboBox")
        verify(label.visible && choice.visible)
        compare(choice.currentValue, "")
        choice.activated(choice.indexOfValue("en"))
        compare(language.language, "en")
        compare(findChild(page, "launchAtSignInRow").visible, false)
        save("android-language")
    }
    function test_homeConnectedPlan() {
        const before = testDriver.subscriptionRefreshCount()
        testDriver.setSubscriptionFixture("active", 31536000, true, true, false, true,
            "22222222-2222-4222-8222-222222222222")
        tryVerify(function() { return testDriver.subscriptionRefreshCount() > before })
        tryCompare(testDriver.controller.subscriptionController, "busy", false)
        tryVerify(function() { return testDriver.controller.subscription.available === true })
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        show(home)
        save("home-connected-plan")
    }
    function test_longButtonAndCombo() {
        shown = longButton.createObject(viewport)
        verify(shown !== null)
        wait(100)
        verify(shown.height > Theme.controlHeight)
        assertTextFits(shown)
        shown.destroy()
        shown = combo.createObject(viewport)
        wait(100)
        verify(shown.height > Theme.controlHeight)
        shown.popup.open()
        save("protocol-combo", shown.popup.contentItem)
        shown.popup.close()
    }
    function test_applicationDevicesAndReset() {
        testDriver.setDevicesFixture(false)
        tryCompare(testDriver.controller.devicesController, "busy", false)
        const page = show(application)
        save("application-devices")
        const confirmation = findChild(page, "deviceRevokeConfirmation")
        verify(confirmation !== null)
        confirmation.targetName = "Другое устройство с длинным названием"
        confirmation.open()
        save("device-signout-confirmation", confirmation.contentItem)
        confirmation.close()
        page.confirmReset = true
        save("application-reset-confirmation")
    }
    function test_sheetHeaderSurvivesLongScroll() {
        const dialog = show(installer)
        const scroll = findScroll(dialog.contentItem)
        verify(scroll !== null)
        const header = dialog.contentItem.children[0]
        verify(header.closeEnabled !== undefined)
        verify(header.height >= header.implicitHeight - 1)
        verify(scroll.y >= header.y + header.height - 1)
        verify(scroll.clip)
        verify(scroll.contentHeight > scroll.availableHeight)
        scroll.contentItem.contentY = scroll.contentHeight - scroll.availableHeight
        wait(100)
        verify(scroll.y >= header.y + header.height - 1)
        save("self-hosted-header-after-scroll", dialog.contentItem)
    }
    function test_samsungFullHeight() {
        testCase.height = 914
        testCase.Window.window.height = 914
        show(settings)
        save("settings-samsung-full-height")
    }
    function test_liveMobileCountersAndServiceOwnedReserve() {
        liveController.sessionReceivedBytes = 10485760
        liveController.sessionSentBytes = 2097152
        liveController.automaticBackupAvailable = true
        liveController.standbyState = "Ready"
        liveController.standbyRouteSummary = "ENX-02 (Hysteria2)"
        const page = show(liveHome)
        const traffic = findChild(page, "trafficStatistics")
        const device = findChild(page, "subscriptionDeviceTraffic")
        const server = findChild(page, "subscriptionServerDeviceTraffic")
        const backup = findChild(page, "standbyStatus")
        const serverBefore = server.text
        const readyText = Qt.platform.os === "ios"
            ? qsTranslate("HomePage", "Reserve unavailable")
            : qsTranslate("HomePage", "Reserve ready: %1").arg("ENX-02 (Hysteria2)")
        compare(backup.text, readyText)
        compare(traffic.text, qsTranslate("HomePage", "Received %1  ·  Sent %2")
            .arg(page.formatBytes(10485760)).arg(page.formatBytes(2097152)))
        if (page.mobilePlatform)
            compare(device.text, qsTranslate("HomePage", "This connection: %1")
                .arg(page.formatBytes(12582912)))
        liveController.sessionReceivedBytes = 15728640
        liveController.sessionSentBytes = 5242880
        liveController.connectionChanged()
        compare(traffic.text, qsTranslate("HomePage", "Received %1  ·  Sent %2")
            .arg(page.formatBytes(15728640)).arg(page.formatBytes(5242880)))
        if (page.mobilePlatform)
            compare(device.text, qsTranslate("HomePage", "This connection: %1")
                .arg(page.formatBytes(20971520)))
        compare(server.text, serverBefore)
        liveController.automaticBackupAvailable = false
        compare(backup.text, readyText)
        liveController.standbyState = "Unavailable"
        liveController.automaticBackupAvailable = true
        compare(backup.text, qsTranslate("HomePage", "Reserve unavailable"))
        liveController.standbyState = "Ready"
        save("home-connected-live")
    }
}
