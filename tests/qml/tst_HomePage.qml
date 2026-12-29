import QtQuick
import QtTest
import Devour

TestCase {
    id: testCase

    name: "HomePageApplicationController"
    when: windowShown
    readonly property int defaultTestWidth: 440
    readonly property int defaultTestHeight: 800

    width: defaultTestWidth
    height: defaultTestHeight
    visible: true

    QtObject {
        id: startupPreferences
        property bool startedAtSignIn: false
        property bool launchAtSignInAvailable: true
        property bool launchAtSignIn: false
        property bool connectOnStart: true
        property bool startInTray: false
        property string language: ""
        property string diagnosticsFolder: ""
        function reset() {}
    }

    Component {
        id: startupShellComponent
        App {
            visible: false
            applicationController: testDriver.controller
            preferences: startupPreferences
        }
    }

    QtObject {
        id: trayStartPreferences
        property bool startedAtSignIn: true
        property bool launchAtSignInAvailable: true
        property bool launchAtSignIn: true
        property bool connectOnStart: false
        property bool startInTray: true
        property string language: ""
        property string diagnosticsFolder: ""
        function reset() {}
    }

    Component {
        id: trayStartShellComponent
        App {
            applicationController: testDriver.controller
            preferences: trayStartPreferences
        }
    }

    QtObject {
        id: restoredProtocolPreferences
        property bool startedAtSignIn: false
        property bool launchAtSignInAvailable: true
        property bool launchAtSignIn: false
        property bool connectOnStart: false
        property bool startInTray: false
        property string tunnelProtocol: "wireguard"
        property string language: ""
        property string diagnosticsFolder: ""
        function reset() {}
    }

    Component {
        id: restoredProtocolShellComponent
        App {
            visible: false
            applicationController: testDriver.controller
            preferences: restoredProtocolPreferences
        }
    }

    // A read-only cached profile awaiting the service's staging authority.
    // Keep the real route model so this UI test verifies retained route data.
    QtObject {
        id: startingProfileFixture
        property bool clientServiceStarting: true
        property bool clientProfileReady: false
        property bool clientNeedsAccessKey: false
        property bool clientRecoverable: false
        property bool clientLifecycleBusy: false
        property string clientLifecycleError: "service_unavailable"
        property bool canStart: false
        property bool canRetry: false
        property bool online: false
        property bool busy: false
        property bool stopping: false
        property bool stopRetryAvailable: false
        property bool offlineProtected: false
        property bool trafficProtected: false
        property bool demoMode: false
        property bool egressCheckFailing: false
        property string connectionState: "Disconnected"
        property string protectionState: "Unprotected"
        property string connectionProgress: ""
        property string homeActionError: ""
        property string startUnavailableReason: "Waiting for profile staging"
        property string activeRouteSummary: ""
        property string standbyRouteSummary: ""
        property string standbyState: "Unavailable"
        property string temporaryExitRegion: ""
        property real sessionReceivedBytes: 0
        property real sessionSentBytes: 0
        property int translationRevision: testDriver.controller.translationRevision
        property var updateDiscoveryController: null
        property var subscription: ({ available: false })
        signal subscriptionDataChanged()
        signal connectionChanged()
        function countryName(code) { return testDriver.controller.countryName(code) }
        function flagSource(code) { return testDriver.controller.flagSource(code) }
        property int stopCalls: 0
        property int startCalls: 0
        function stop() { ++stopCalls }
        function start() { ++startCalls }
        function retry() { ++startCalls }
    }

    QtObject {
        id: updateOffer
        property bool available: true
        property string version: "0.7.10"
        property bool busy: false
        property bool canInstallMsi: true
        property string directDownloadName: ""
        property string installCommand: ""
        property string updateStatus: ""
        property int updatePercent: 100
    }

    Component {
        id: startingProfileHomeComponent
        HomePage {
            width: testCase.width
            height: testCase.height
            applicationController: startingProfileFixture
            routeSettings: homeRoute
        }
    }

    // The shell (App.qml) holds one RouteSettings for Home and the settings
    // pages; this mirrors its bindings.
    RouteSettings {
        id: homeRoute

        applicationController: testDriver.controller
        connectionLocked: testDriver.controller.canDisconnect
        catalogEnforced: testDriver.controller.clientLifecycleConfigured
        catalogBusy: testDriver.controller.clientCatalogBusy
        catalogReady: testDriver.controller.clientCatalogReady
        catalogProtocols: testDriver.controller.clientCatalogProtocols
    }

    HomePage {
        id: homePage

        anchors.fill: parent
        applicationController: testDriver.controller
        routeSettings: homeRoute
    }

    QtObject {
        id: subscriptionSink
        property bool available: false
        property bool supportsMessages: true
        property int messageCount: 0
        property int restoreCount: 0
        property string lastTitle: ""
        property string lastBody: ""
        signal subscriptionMessageClicked()
        function showSubscriptionMessage(title, body) {
            ++messageCount
            lastTitle = title
            lastBody = body
        }
        function restore() { ++restoreCount }
    }

    SubscriptionNotificationAdapter {
        applicationController: testDriver.controller
        sink: subscriptionSink
    }

    SignalSpy {
        id: activationSpy
        target: homePage
        signalName: "activationRequested"
    }

    DiagnosticsReportDialog {
        id: metadataReportDialog
        controller: testDriver.controller.diagnosticsController
    }

    Connections {
        target: testDriver.controller
        function onDiagnosticReportRequested(resource) {
            metadataReportDialog.resource = resource
            metadataReportDialog.open()
        }
        function onFocusSubscriptionRequested() {
            homePage.focusSubscriptionCard()
        }
    }

    ConnectionPage {
        id: connectionPage

        visible: false
        routeSettings: homeRoute
    }

    // Home > Exit points holds the second protocol picker over the same
    // RouteSettings (App.qml keeps both pages alive across tab switches).
    LocationsPage {
        id: locationsPage

        visible: false
        width: testCase.width
        height: testCase.height
        routeSettings: homeRoute
    }

    // A connected controller whose route the test replaces at will. Like the
    // real one it validates a choice against its applied candidates and the
    // entry and exit constraints (validatedCandidates, entryPool,
    // exitEntries), which may differ from the published entryServers, and
    // names that route in routeValidationContext.
    QtObject {
        id: refusalController
        property int translationRevision: 0
        property var entryServers: []
        property string exitRegion: "nl"
        property var exits: ({ "available": false })
        property bool poolSourceActive: false
        property string selectedPoolServerLabel: "Own server"
        property string activePublicProtocol: "wireguard"
        property string routePreferenceError: ""
        property string openVpnUnavailableReason: ""
        property var unavailableProtocolMessages: []
        property bool openVpnLanConnected: false
        property bool openVpnLanProtectionRetained: false
        property bool openVpnLanAvailable: false
        property string openVpnLanState: ""
        property string openVpnLanError: ""
        property string openVpnComponentState: ""
        // [protocol, entry] pairs the validator uses.
        property var validatedCandidates: []
        property var entryPool: []
        property var exitEntries: []
        property bool protectedReconnectUnsupported: false
        readonly property string routeValidationContext: JSON.stringify([
            poolSourceActive ? "pool" : "operator", validatedCandidates, entryPool, exitEntries])
        property int reconnects: 0
        property int entryReconnects: 0
        signal connectionChanged()
        function countryName(code) { return code.toUpperCase() }
        function eligible(code) {
            return validatedCandidates.some(candidate => candidate[0] === code
                && (entryPool.length === 0 || entryPool.indexOf(candidate[1]) >= 0)
                && (exitEntries.length === 0 || exitEntries.indexOf(candidate[1]) >= 0))
        }
        function reconnectWithProtocol(code) {
            ++reconnects
            if (code.length > 0 && !eligible(code)) {
                routePreferenceError = "no_eligible_candidate"
            } else if (code !== activePublicProtocol && protectedReconnectUnsupported) {
                routePreferenceError = "protection_reconnect_unsupported"
            } else {
                routePreferenceError = ""
            }
            connectionChanged()
            return routePreferenceError.length === 0
        }
        function reconnectWithEntryPool(codes) {
            ++entryReconnects
            entryPool = codes
            routePreferenceError = ""
            connectionChanged()
            return true
        }
    }

    RouteSettings {
        id: refusalRoute
        applicationController: refusalController
        connectionLocked: true
    }

    // Hidden outside its own test so it never covers Home's controls.
    Column {
        id: refusalPickers
        visible: false
        width: testCase.width

        RouteProtocolSettings {
            id: refusalExits
            width: refusalPickers.width
            routeSettings: refusalRoute
        }

        RouteProtocolSettings {
            id: refusalSettings
            width: refusalPickers.width
            routeSettings: refusalRoute
        }
    }

    ServersPage {
        id: entryPage
        visible: false
        width: testCase.width
        height: testCase.height
        routeSettings: homeRoute
    }

    SettingsPage {
        id: settingsPage

        visible: false
        width: testCase.width
        height: testCase.height
        applicationController: testDriver.controller
        routeSettings: homeRoute
    }

    RouteSettings {
        id: signedCatalogDrawer

        catalogEnforced: true
        applicationController: testDriver.controller
        connectionLocked: testDriver.controller.canDisconnect
    }

    ActivationPage {
        id: accessKeyDialog

        visible: false
        applicationController: testDriver.controller
    }

    AboutPage {
        id: aboutPage
        visible: false
        width: testCase.width
        height: testCase.height
        applicationController: testDriver.controller
    }

    function resizeTestViewport(width, height) {
        const window = testCase.Window.window
        verify(window !== null)
        window.width = width
        window.height = height
        testCase.width = width
        testCase.height = height
        wait(0)
    }

    function init() {
        resizeTestViewport(defaultTestWidth, defaultTestHeight)
        metadataReportDialog.close()
        subscriptionSink.available = false
        subscriptionSink.supportsMessages = true
        subscriptionSink.messageCount = 0
        subscriptionSink.restoreCount = 0
        subscriptionSink.lastTitle = ""
        subscriptionSink.lastBody = ""
        activationSpy.clear()
        testDriver.reset()
        testDriver.controller.diagnosticsController.includeCounters = false
        accessKeyDialog.keyText = ""
        accessKeyDialog.attempted = false
        homeRoute.protocolPinned = false
        homeRoute.protocolIndex = 0
        homeRoute.acceptCurrentProtocolChoice()
        signedCatalogDrawer.catalogEnforced = true
        signedCatalogDrawer.catalogBusy = false
        signedCatalogDrawer.catalogReady = false
        signedCatalogDrawer.catalogProtocols = []
        signedCatalogDrawer.retainedProtocolOptions = []
        signedCatalogDrawer.protocolPinned = false
        signedCatalogDrawer.protocolIndex = 0
        signedCatalogDrawer.acceptCurrentProtocolChoice()
        signedCatalogDrawer.entryMode = "auto"
        signedCatalogDrawer.poolCodes = []
        signedCatalogDrawer.serverCode = ""
        if (!testDriver.controller.clientProfileReady) {
            testDriver.startLifecycle()
        }
        tryCompare(testDriver.controller, "clientProfileReady", true)
        tryCompare(testDriver.controller, "clientPolicyRestricted", false)
        tryCompare(testDriver.controller, "clientPolicyBusy", false)
        tryCompare(testDriver.controller.metadataController, "busy", false)
        tryVerify(function() { return testDriver.subscriptionRefreshCount() > 0 }, 5000)
        tryCompare(testDriver.controller.subscriptionController, "busy", false)
        tryVerify(function() { return testDriver.controller.subscription.available === false }, 5000)
        compare(testDriver.controller.connectionState, "Disconnected")
        compare(testDriver.controller.clientLifecycleConfigured, true)
        compare(testDriver.controller.clientLifecycleBusy, false)
        compare(testDriver.controller.clientLifecycleState, "enrolled_offline")
        compare(testDriver.controller.clientLifecycleError, "none")
        compare(testDriver.controller.clientCatalogBusy, false)
        compare(testDriver.controller.clientCatalogReady, true)
        compare(
            testDriver.controller.clientCatalogError,
            "none")
        compare(testDriver.controller.clientCatalogProtocols.length, 5)
    }

    function cleanup() {
        resizeTestViewport(defaultTestWidth, defaultTestHeight)
        metadataReportDialog.close()
    }

    function cleanupTestCase() {
        testDriver.shutdown()
    }

    function test_startupAutoConnectAlreadyReady_data() {
        return [
            {tag: "ready before window", enabled: true, suppressed: false, expectedConnections: 1},
            {tag: "installer suppression", enabled: true, suppressed: true, expectedConnections: 0},
            {tag: "preference disabled", enabled: false, suppressed: false, expectedConnections: 0}
        ]
    }

    function test_startupAutoConnectAlreadyReady(data) {
        // On Linux a Stop withholds the automatic start for the rest of the
        // process. qml-startup-connect runs this function before any Stop.
        if (data.expectedConnections === 1 && testDriver.controller.startupConnectBlocked) {
            skip("an earlier Stop withholds the automatic start")
        }
        compare(testDriver.controller.clientProfileReady, true)
        compare(testDriver.controller.clientLifecycleBusy, false)
        compare(testDriver.agentConnectCount(), 0)
        startupPreferences.connectOnStart = data.enabled
        const startupShell = createTemporaryObject(startupShellComponent, testCase,
            {suppressAutoConnect: data.suppressed})
        verify(startupShell !== null)
        if (data.expectedConnections === 1) {
            tryCompare(testDriver.controller, "connectionState", "Online")
        }
        startupShell.tryAutoConnect()
        startupShell.tryAutoConnect()
        compare(testDriver.agentConnectCount(), data.expectedConnections)
        if (data.expectedConnections === 0) {
            compare(testDriver.controller.connectionState, "Disconnected")
        } else {
            testDriver.controller.stop()
            tryCompare(testDriver.controller, "connectionState", "Disconnected")
        }
        startupShell.suppressAutoConnect = true
        startupShell.quitting = true
        startupPreferences.connectOnStart = true
    }

    function test_restoredProtocolReachesAdoptedTunnel_data() {
        return [
            {tag: "tunnel before window", windowFirst: false, locked: false},
            {tag: "tunnel after window", windowFirst: true, locked: false},
            {tag: "service call running", windowFirst: true, locked: true}
        ]
    }

    function test_restoredProtocolReachesAdoptedTunnel(data) {
        if (!data.windowFirst) {
            testDriver.controller.start()
            tryCompare(testDriver.controller, "connectionState", "Online")
        }
        const shell = createTemporaryObject(restoredProtocolShellComponent, testCase)
        verify(shell !== null)
        tryCompare(shell, "protocolRestoreSettled", true)
        let asked = false
        let refused = false
        // The controller refuses a protocol change while it reports a change
        // of its own, exactly as during a service call.
        const applyDuringReport = () => {
            if (asked || !testDriver.controller.online) return
            asked = true
            shell.applyRestoredProtocol()
            refused = testDriver.controller.routePreferenceError === "connection_locked"
        }
        if (data.locked) testDriver.controller.connectionChanged.connect(applyDuringReport)
        if (data.windowFirst) {
            compare(testDriver.controller.managedProtocolPin, "")
            testDriver.controller.start()
            tryCompare(testDriver.controller, "connectionState", "Online")
        }
        if (data.locked) {
            testDriver.controller.connectionChanged.disconnect(applyDuringReport)
            verify(refused)
        }
        // Failover honours the pin shown in settings; the tunnel is not touched.
        tryCompare(testDriver.controller, "managedProtocolPin", "wireguard")
        compare(testDriver.controller.eligibleCandidateCount, 2)
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.agentConnectCount(), 1)
        shell.quitting = true
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
    }

    // Started at sign-in into the tray and then opened by the user: a later
    // saved preference must not hide the window again (04.11: saving the
    // protocol pin sent the open window back to the tray).
    function test_trayStartedWindowStaysOpenAfterPreferenceChange() {
        const shell = createTemporaryObject(trayStartShellComponent, testCase)
        verify(shell !== null)
        compare(shell.visible, false)
        shell.show()
        tryCompare(shell, "visible", true)
        trayStartPreferences.startInTray = false
        trayStartPreferences.startInTray = true
        wait(0)
        compare(shell.visible, true)
        shell.suppressAutoConnect = true
        shell.quitting = true
        shell.hide()
    }

    function test_signInRestoreKeepsWindowVisibleWithoutTray() {
        trayStartPreferences.startInTray = false
        const shell = createTemporaryObject(trayStartShellComponent, testCase,
            {restoreLinuxDesktopInTray: true, suppressAutoConnect: true})
        trayStartPreferences.startInTray = true
        verify(shell !== null)
        verify(!shell.trayResident, "The offscreen fixture requires no platform tray")
        tryCompare(shell, "visible", true)
        compare(testDriver.controller.windowVisible, true)
        shell.quitting = true
        shell.hide()
    }

    function visibleTextContains(item, needle) {
        if (!item || item.visible === false) {
            return false
        }
        if (item.text !== undefined && String(item.text).indexOf(needle) >= 0) {
            return true
        }
        const childItems = item.children || []
        for (let index = 0; index < childItems.length; ++index) {
            if (visibleTextContains(childItems[index], needle)) {
                return true
            }
        }
        return false
    }

    function countVisibleNamed(item, name) {
        if (!item || item.visible === false) return 0
        let count = item.objectName === name ? 1 : 0
        const children = item.children || []
        for (let index = 0; index < children.length; ++index) {
            count += countVisibleNamed(children[index], name)
        }
        return count
    }

    function verifyQuietMain() {
        const removed = ["serviceStatusCard", "serviceStatusButton",
            "metadataError-notices", "metadataError-status",
            "metadataRetry-notices", "metadataRetry-status",
            "metadataReport-notices", "metadataReport-status",
            "connectionProbeButton", "openConnectionDiagnosticsButton", "diagnosticsStatus"]
        for (let index = 0; index < removed.length; ++index) {
            compare(findChild(homePage, removed[index]), null, removed[index] + " must stay out of Home")
        }
        verify(!visibleTextContains(homePage, "Service status:"))
        verify(!visibleTextContains(homePage, "could not be loaded"))
        verify(!visibleTextContains(homePage, "Diagnostic log is being recorded"))
    }

    function test_mainBeforeActivationUsesPowerCircle() {
        testDriver.setPairingUnenrolledFixture()
        tryCompare(testDriver.controller, "clientNeedsAccessKey", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller.metadataController, "busy", false)
        verify(homePage.activationPending)
        verifyQuietMain()
        compare(findChild(homePage, "homeStatusTitle").text, "No access key")
        compare(findChild(homePage, "accessKeyField"), null)
        compare(findChild(homePage, "activateButton"), null)
        const power = findChild(homePage, "connectionButton")
        verify(power !== null && power.visible && power.enabled)
        compare(power.activationRequired, false)
        compare(power.recoveryRequired, false)
        compare(findChild(homePage, "subscriptionCard").visible, false)
        compare(countVisibleNamed(homePage, "lifecycleFailure"), 0)
        const eventsBefore = testDriver.agentEventCount()
        const metadataBefore = testDriver.metadataRefreshCount()
        const submittedBefore = testDriver.submittedActivationKey()
        power.clicked()
        compare(activationSpy.count, 1)
        compare(testDriver.agentEventCount(), eventsBefore)
        compare(testDriver.controller.connectionState, "Disconnected")
        compare(testDriver.controller.clientLifecycleBusy, false)
        compare(testDriver.submittedActivationKey(), submittedBefore)
        const refreshes = testDriver.metadataRefreshCount()
        wait(250)
        compare(testDriver.metadataRefreshCount(), refreshes)
        compare(testDriver.metadataRefreshCount(), metadataBefore)
    }

    function test_mainMetadataFailuresDoNotCreateBanners() {
        const before = testDriver.metadataRefreshCount()
        testDriver.setMetadataErrors()
        tryVerify(function() { return testDriver.metadataRefreshCount() > before }, 5000)
        tryCompare(testDriver.controller.metadataController, "busy", false)
        verifyQuietMain()
        compare(countVisibleNamed(homePage, "lifecycleFailure"), 0)
        compare(testDriver.reportRequestCount, 0)
    }

    function test_mainKeepsProtocolsAndOneConnectError() {
        const protocols = testDriver.controller.clientCatalogProtocols
        compare(protocols.length, 5)
        for (const protocol of ["wireguard", "amneziawg", "openvpn", "hysteria2", "xray"]) {
            verify(protocols.indexOf(protocol) >= 0)
        }
        verifyQuietMain()
        compare(countVisibleNamed(homePage, "lifecycleFailure"), 0)

        // The signed catalog offers Hysteria2, while this synthetic device's
        // candidate list has no Hysteria2 entry. An explicit Connect must
        // explain that refusal once without preparing any tunnel.
        let unavailableProtocolIndex = -1
        for (let index = 0; index < homeRoute.availableProtocolOptions.length; ++index) {
            if (homeRoute.availableProtocolOptions[index].catalogCode === "hysteria2") {
                unavailableProtocolIndex = index
            }
        }
        verify(unavailableProtocolIndex >= 0)
        homeRoute.protocolPinned = true
        homeRoute.protocolIndex = unavailableProtocolIndex
        const eventsBeforeConnect = testDriver.agentEventCount()
        findChild(homePage, "connectionButton").clicked()
        compare(testDriver.controller.connectionState, "Disconnected")
        compare(testDriver.agentEventCount(), eventsBeforeConnect)
        tryVerify(function() { return testDriver.controller.homeActionError.length > 0 })
        compare(countVisibleNamed(homePage, "lifecycleFailure"), 1)
    }

    function test_mainCachedProfileRemainsUsableWhenPolicyExpires() {
        compare(testDriver.controller.canStart, true)
        const power = findChild(homePage, "connectionButton")
        const title = findChild(homePage, "homeStatusTitle")
        const detail = findChild(homePage, "homeStatusDetail")
        compare(title.text, "Ready")
        const eventsBefore = testDriver.agentEventCount()

        // Metadata expiry cannot revoke an otherwise valid cached VPN profile.
        testDriver.setPolicy(false, false, 100)
        tryCompare(testDriver.controller, "clientPolicyFresh", false)
        compare(testDriver.controller.clientProfileReady, true)
        tryCompare(testDriver.controller, "clientPolicyRestricted", false)
        tryCompare(power, "enabled", true)
        compare(title.text, "Ready")
        compare(detail.text, "Automatic route is ready")
        compare(countVisibleNamed(homePage, "lifecycleFailure"), 0)
        verifyQuietMain()
        compare(testDriver.agentEventCount(), eventsBefore)

        // Expiry also starts a refresh of the old synthetic publication. Let
        // that request finish before publishing a fresh server response;
        // refreshClientPolicy intentionally coalesces concurrent requests.
        tryCompare(testDriver.controller, "clientPolicyBusy", false)
        testDriver.setPolicy(false, false, 3600000)
        tryCompare(testDriver.controller, "clientPolicyBusy", false)
        tryCompare(testDriver.controller, "clientPolicyRestricted", false)
        tryCompare(power, "enabled", true)
        compare(title.text, "Ready")
        compare(testDriver.controller.startUnavailableReason, "")
        compare(countVisibleNamed(homePage, "lifecycleFailure"), 0)
    }

    function test_cachedProfileServiceStartupKeepsRouteAndShowsNeutralState() {
        const page = createTemporaryObject(startingProfileHomeComponent, testCase)
        verify(page !== null)
        compare(startingProfileFixture.canStart, false)
        compare(page.serviceStarting, true)
        compare(page.connectionUnavailable, false)
        compare(findChild(page, "homeStatusTitle").text, "Starting the VPN service…")
        compare(findChild(page, "homeStatusDetail").text, "")
        const power = findChild(page, "connectionButton")
        compare(power.busy, true)
        compare(power.enabled, false)
        verify(!visibleTextContains(page, "UNAVAILABLE"))
        const route = findChild(page, "routeCardDetail")
        verify(route.visible)
        compare(route.text, homeRoute.entryStatusText + "  ·  " + homeRoute.protocolSummary)
        verify(route.text.length > 0)
        compare(countVisibleNamed(page, "lifecycleFailure"), 0)
    }

    // An update notice must not take the height of the connection block, which
    // would scale the whole of it down.
    function test_updateNoticeDoesNotShrinkHome_data() {
        // Pages of an 800 px window and of one on a lower screen.
        return [{tag: "ready", height: 740, connected: false}, {tag: "connected", height: 740, connected: true},
                {tag: "ready, lower window", height: 690, connected: false},
                {tag: "connected, lower window", height: 690, connected: true}]
    }

    function test_updateNoticeDoesNotShrinkHome(data) {
        const fixture = startingProfileFixture
        const saved = {}
        for (const name of ["subscription", "connectionState", "standbyState", "activeRouteSummary"])
            saved[name] = fixture[name]
        startingProfileFixture.clientServiceStarting = false
        startingProfileFixture.clientProfileReady = true
        startingProfileFixture.canStart = true
        startingProfileFixture.subscription = {
            available: true, title: "Owner", usedBytes: 280e9, limitBytes: 0,
            deviceUsedBytes: 83e9, expiresAt: new Date(2036, 7, 19)
        }
        if (data.connected) {
            fixture.online = true
            fixture.trafficProtected = true
            fixture.connectionState = "Online"
            fixture.protectionState = "Protected"
            fixture.standbyState = "Ready"
            fixture.activeRouteSummary = "Server 1  ·  Hysteria2"
        }
        try {
            const page = createTemporaryObject(startingProfileHomeComponent, testCase, {height: data.height})
            verify(page !== null)
            const centre = findChild(page, "homeCentreColumn")
            verify(waitForPolish(page))
            verify(findChild(page, "subscriptionPlanTraffic").visible)
            compare(findChild(page, "trafficStatistics").visible, data.connected)
            const scale = centre.scale
            verify(scale === 1 || (data.connected && data.height < 740), "the block alone must fit: " + scale)
            startingProfileFixture.updateDiscoveryController = updateOffer
            tryCompare(findChild(page, "updateNotice"), "visible", true)
            for (const status of ["", "downloading", "confirming", "download_failed"]) {
                updateOffer.updateStatus = status
                verify(waitForPolish(page))
                verify(centre.scale >= scale - 0.01, "scaled down with the update status '" + status + "': "
                    + centre.implicitHeight + " in " + centre.parent.height)
            }
        } finally {
            updateOffer.updateStatus = ""
            startingProfileFixture.updateDiscoveryController = null
            for (const name in saved) fixture[name] = saved[name]
            fixture.online = false
            fixture.trafficProtected = false
            fixture.protectionState = "Unprotected"
            startingProfileFixture.canStart = false
            startingProfileFixture.clientProfileReady = false
            startingProfileFixture.clientServiceStarting = true
        }
    }

    // A running service session found while its protection read is still
    // pending (discovery not finished, so the controller still reports
    // service-starting) must keep an enabled STOP that only ever stops.
    function test_unadoptedSessionDuringPendingDiscoveryKeepsStop() {
        startingProfileFixture.stopCalls = 0
        startingProfileFixture.startCalls = 0
        startingProfileFixture.clientProfileReady = true
        startingProfileFixture.stopRetryAvailable = true
        try {
            const page = createTemporaryObject(startingProfileHomeComponent, testCase)
            verify(page !== null)
            compare(startingProfileFixture.clientServiceStarting, true)
            compare(page.serviceStarting, false)
            verify(findChild(page, "homeStatusTitle").text !== "Starting the VPN service…")
            const power = findChild(page, "connectionButton")
            compare(power.busy, false)
            compare(power.protectedConnection, true)
            compare(power.enabled, true)
            mouseClick(power)
            compare(startingProfileFixture.stopCalls, 1)
            compare(startingProfileFixture.startCalls, 0)
        } finally {
            startingProfileFixture.stopRetryAvailable = false
            startingProfileFixture.clientProfileReady = false
        }
    }

    function test_stoppedVpnShowsCleanupAndEnablesConnectWhenItFinishes() {
        startingProfileFixture.connectionState = "StoppedWithCleanupPending"
        startingProfileFixture.homeActionError = "Stopped, finishing cleanup"
        startingProfileFixture.startUnavailableReason = "The VPN service is finishing cleanup."
        try {
            const page = createTemporaryObject(startingProfileHomeComponent, testCase)
            verify(page !== null)
            const status = findChild(page, "homeStatusTitle")
            const power = findChild(page, "connectionButton")
            compare(status.text, "Stopped, finishing cleanup")
            compare(power.busy, false)
            compare(power.enabled, false)
            verify(visibleTextContains(power, "CLEANUP"))
            compare(findChild(page, "homeStatusDetail").text, "The VPN service is finishing cleanup.")
            compare(countVisibleNamed(page, "lifecycleFailure"), 0)

            startingProfileFixture.connectionState = "Disconnected"
            startingProfileFixture.homeActionError = ""
            startingProfileFixture.clientServiceStarting = false
            startingProfileFixture.clientProfileReady = true
            startingProfileFixture.canStart = true
            tryCompare(status, "text", "Ready")
            compare(power.enabled, true)
        } finally {
            startingProfileFixture.connectionState = "Disconnected"
            startingProfileFixture.homeActionError = ""
            startingProfileFixture.clientServiceStarting = true
            startingProfileFixture.clientProfileReady = false
            startingProfileFixture.canStart = false
            startingProfileFixture.startUnavailableReason = "Waiting for profile staging"
        }
    }

    function test_stoppingVpnIsNotShownAsReady() {
        startingProfileFixture.clientProfileReady = true
        startingProfileFixture.clientServiceStarting = false
        try {
            const page = createTemporaryObject(startingProfileHomeComponent, testCase)
            verify(page !== null)
            startingProfileFixture.connectionState = "Stopping"
            compare(findChild(page, "homeStatusTitle").text, "Stopping VPN")
            compare(findChild(page, "homeStatusDetail").text, "")
            compare(page.stateBadge, "STOPPING")
            startingProfileFixture.connectionState = "StopUnconfirmed"
            compare(page.stateBadge, "WAITING")
            startingProfileFixture.connectionState = "Disconnected"
            compare(page.stateBadge, "OFF")
        } finally {
            startingProfileFixture.connectionState = "Disconnected"
            startingProfileFixture.clientServiceStarting = true
            startingProfileFixture.clientProfileReady = false
        }
    }

    function test_homeCoexistenceErrorFollowsControllerThroughRecovery() {
        const conflict = 'VPN adapter "WorkAlt" carries internet traffic. Devour cannot run alongside it. Turn it off and try again.'
        startingProfileFixture.clientProfileReady = true
        startingProfileFixture.clientServiceStarting = false
        startingProfileFixture.connectionState = "ForeignVpn"
        startingProfileFixture.homeActionError = conflict
        try {
            const page = createTemporaryObject(startingProfileHomeComponent, testCase)
            verify(page !== null)
            const label = findChild(page, "lifecycleFailure")
            compare(label.text, conflict)
            verify(label.visible)

            startingProfileFixture.connectionState = "Online"
            startingProfileFixture.online = true
            startingProfileFixture.trafficProtected = true
            startingProfileFixture.protectionState = "Protected"
            compare(label.text, conflict)
            verify(label.visible)

            startingProfileFixture.homeActionError = ""
            tryCompare(label, "text", "")
            tryCompare(label, "visible", false)
            verify(findChild(page, "connectionButton").protectedConnection)
        } finally {
            startingProfileFixture.clientProfileReady = false
            startingProfileFixture.clientServiceStarting = true
            startingProfileFixture.connectionState = "Disconnected"
            startingProfileFixture.homeActionError = ""
            startingProfileFixture.online = false
            startingProfileFixture.trafficProtected = false
            startingProfileFixture.protectionState = "Unprotected"
        }
    }

    function test_homeAndTrayExposeReleaseInRecoveryAndSafeMode() {
        for (const safeMode of [false, true]) {
            if (safeMode) {
                tryCompare(testDriver.controller, "canStart", true)
                testDriver.controller.start()
                tryCompare(testDriver.controller, "connectionState", "Online")
            }
            testDriver.setProtectionRecoveryFixture(safeMode)
            const control = testDriver.controller.protectionController
            tryCompare(control, "phase", safeMode ? "safe_mode_protected" : "recovery_protected")
            verify(testDriver.controller.offlineProtected)
            verify(testDriver.controller.canDisconnect)
            const exit = findChild(homePage, "stopProtectionButton")
            verify(exit.visible)
            verify(exit.enabled)
            mouseClick(exit)
            tryCompare(control, "phase", "idle_open")
            tryCompare(testDriver.controller, "offlineProtected", false)
        }
    }

    function test_releaseTravelsWhileSerialConnectIsInFlight() {
        testDriver.setProtectionRecoveryFixture()
        const control = testDriver.controller.protectionController
        tryCompare(control, "phase", "recovery_protected")
        verify(testDriver.releaseDuringSimulatedSlowConnect())
        tryCompare(control, "phase", "idle_open")
    }

    function test_mainServiceRecoveryResumesAfterIdleAndOnline() {
        testDriver.setProtectionRecoveryFixture()
        tryCompare(testDriver.controller, "canStart", false)
        testDriver.setProtectionIdleFixture()
        tryCompare(testDriver.controller, "canStart", true)
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        testDriver.setProtectionRecoveryFixture()
        tryCompare(testDriver.controller.protectionController, "phase", "recovery_protected")
        testDriver.setProtectionFixture(false, false)
        tryCompare(testDriver.controller.protectionController, "phase", "online_protected")
        tryCompare(testDriver.controller, "connectionState", "Online")
        verify(testDriver.controller.canDisconnect)
        const mutations = testDriver.protectionMutationCount()
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(testDriver.protectionMutationCount(), mutations)
        verify(testDriver.controller.canStart)
    }

    function test_mainUnavailableExplainsRequiredUpdate() {
        testDriver.setPolicy(true, false, 3600000)
        tryCompare(testDriver.controller, "clientPolicyRestricted", true)
        compare(testDriver.controller.clientProfileReady, true)
        const power = findChild(homePage, "connectionButton")
        tryCompare(power, "enabled", false)
        compare(findChild(homePage, "homeStatusTitle").text, "Connection unavailable")
        compare(findChild(homePage, "homeStatusDetail").text,
            "Update Devour to connect.")
        compare(countVisibleNamed(homePage, "lifecycleFailure"), 0)
        verifyQuietMain()
    }

    function test_keyFormRetainsInputAcrossActivation() {
        accessKeyDialog.editingKey = false
        accessKeyDialog.addingAccount = false
        accessKeyDialog.completingPending = false
        testDriver.setPairingUnenrolledFixture()
        tryCompare(testDriver.controller, "clientNeedsAccessKey", true)
        const key = testDriver.controller.formatAccessKeyInput(
            "G0041061050R3GG28A1C60T3GFSC0721S0ZCE7DW")
        const field = findChild(accessKeyDialog, "accessKeyField")
        const activate = findChild(accessKeyDialog, "activateButton")
        accessKeyDialog.keyText = key
        testDriver.holdNextActivation()
        activate.clicked()
        tryCompare(testDriver.controller, "clientLifecycleBusy", true)
        compare(accessKeyDialog.keyText, key)
        compare(field.text, key)
        tryVerify(function() { return testDriver.submittedActivationKey() === key })
        testDriver.releaseActivation(false)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        compare(testDriver.controller.clientNeedsAccessKey, true)
        compare(accessKeyDialog.keyText, key)
        compare(field.text, key)
        verify(accessKeyDialog.failureText.length > 0)
        testDriver.holdNextActivation()
        activate.clicked()
        tryCompare(testDriver.controller, "clientLifecycleBusy", true)
        compare(accessKeyDialog.keyText, key)
        testDriver.releaseActivation(true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "clientProfileReady", true)
        compare(testDriver.controller.clientNeedsAccessKey, false)
        tryCompare(accessKeyDialog, "keyText", "")
        compare(field.text, "")
    }

    function waitForExitCurrent(code) {
        for (let attempt = 0; attempt < 50; ++attempt) {
            if (signedCatalogDrawer.deviceExits.available === true
                    && signedCatalogDrawer.deviceExits.current === code) {
                return
            }
            wait(100)
        }
        compare(signedCatalogDrawer.deviceExits.current, code)
    }

    function resetExitToAll() {
        if (signedCatalogDrawer.deviceExits.available === true
                && signedCatalogDrawer.deviceExits.current !== "all") {
            testDriver.controller.selectExit("all")
        }
        waitForExitCurrent("all")
    }

    function test_signedCatalogFiltersManualProtocols() {
        compare(signedCatalogDrawer.availableProtocolOptions.length, 0)
        compare(
            signedCatalogDrawer.protocolCustomizationAvailable,
            false)
        verify(
            signedCatalogDrawer.catalogProtocolStatus
                .includes("unavailable"))

        signedCatalogDrawer.catalogBusy = true
        verify(
            signedCatalogDrawer.catalogProtocolStatus
                .includes("Loading connection options"))

        signedCatalogDrawer.catalogBusy = false
        signedCatalogDrawer.catalogProtocols = ["wireguard"]
        signedCatalogDrawer.catalogReady = true
        compare(signedCatalogDrawer.availableProtocolOptions.length, 1)
        compare(
            signedCatalogDrawer.availableProtocolOptions[0].code,
            "wg")
        compare(
            signedCatalogDrawer.availableProtocolOptions[0].catalogCode,
            "wireguard")
        compare(
            signedCatalogDrawer.protocolCustomizationAvailable,
            true)

        signedCatalogDrawer.protocolPinned = true
        signedCatalogDrawer.acceptCurrentProtocolChoice()
        signedCatalogDrawer.catalogProtocols = ["hysteria2"]
        compare(signedCatalogDrawer.protocolPinned, true)
        compare(signedCatalogDrawer.selectedProtocolCatalogCode, "wireguard")
        compare(signedCatalogDrawer.availableProtocolOptions.length, 2)
        compare(
            signedCatalogDrawer.availableProtocolOptions[0].code,
            "wg")

        signedCatalogDrawer.catalogProtocols = ["unknown"]
        compare(signedCatalogDrawer.availableProtocolOptions.length, 1)
        compare(
            signedCatalogDrawer.protocolCustomizationAvailable,
            true)
        signedCatalogDrawer.catalogReady = false
        compare(signedCatalogDrawer.protocolPinned, true)
        compare(signedCatalogDrawer.selectedProtocolCatalogCode, "wireguard")

        signedCatalogDrawer.catalogEnforced = false
        const expectedProtocols = ["wireguard", "amneziawg", "xray", "hysteria2",
            "openvpn", "vmess", "trojan", "shadowsocks", "vless_tls"]
        compare(signedCatalogDrawer.availableProtocolOptions.length, expectedProtocols.length)
        for (let index = 0; index < expectedProtocols.length; ++index) {
            compare(signedCatalogDrawer.availableProtocolOptions[index].catalogCode,
                expectedProtocols[index])
        }
        compare(
            signedCatalogDrawer.protocolCustomizationAvailable,
            true)
    }

    function test_policyRequiredUpdateBlocksStart() {
        testDriver.setPolicy(true, false, 3600000)
        tryCompare(testDriver.controller, "clientPolicyRestricted", true)
        compare(testDriver.controller.canStart, false)
        compare(testDriver.controller.clientPolicyMinimumVersion, "0.3.99")
        compare(findChild(homePage, "homeStatusTitle").text, "Connection unavailable")
        compare(findChild(homePage, "homeStatusDetail").text, "Update Devour to connect.")
        compare(findChild(homePage, "connectionButton").enabled, false)
        const connectsBefore = testDriver.agentConnectCount()
        testDriver.controller.start()
        compare(testDriver.controller.connectionState, "Disconnected")
        compare(testDriver.agentConnectCount(), connectsBefore)
    }

    function test_policyRecommendedUpdateKeepsStartAvailable() {
        testDriver.setPolicy(false, true, 3600000)
        tryCompare(testDriver.controller, "clientPolicyUpdateRecommended", true)
        compare(testDriver.controller.canStart, true)
        compare(testDriver.controller.clientPolicyRecommendedVersion, "0.3.99")
        compare(testDriver.controller.clientPolicyRestricted, false)
        compare(findChild(homePage, "homeStatusTitle").text, "Ready")
        compare(findChild(homePage, "connectionButton").enabled, true)
        verifyQuietMain()
        testDriver.controller.start()
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.agentConnectCount(), 1)
    }

    function test_policyExpiryKeepsCurrentTunnelAndStop() {
        testDriver.controller.start()
        compare(testDriver.controller.connectionState, "Online")
        const candidate = testDriver.controller.activeCandidateId
        const connectsBeforeExpiry = testDriver.agentConnectCount()
        testDriver.setPolicy(false, false, 100)
        tryCompare(testDriver.controller, "clientPolicyFresh", false)
        // Optional policy metadata cannot revoke the signed VPN profile.
        // Its age is still reported honestly and never grants feature authority.
        compare(testDriver.controller.clientPolicyRestricted, false)
        compare(testDriver.controller.clientPolicyError, "expired")
        compare(testDriver.controller.clientProfileReady, true)
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.activeCandidateId, candidate)
        compare(testDriver.agentConnectCount(), connectsBeforeExpiry)
        compare(testDriver.controller.canDisconnect, true)
        compare(findChild(homePage, "connectionButton").enabled, true)
        compare(findChild(homePage, "homeStatusTitle").text, "Protected")
        compare(findChild(homePage, "homeStatusDetail").text,
            "Traffic is routed through the active entry")
        verifyQuietMain()
        testDriver.submitHardFailure()
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(testDriver.controller.activeCandidateId, "qml-backup")
        verify(testDriver.hasAgentEvent("disconnect:" + candidate))
        verify(testDriver.hasAgentEvent("connect:qml-backup"))
        compare(testDriver.agentConnectCount(), connectsBeforeExpiry + 1)
        compare(testDriver.controller.prototypeProtectionEnabled, true)
        compare(testDriver.controller.canRetry, false)
        testDriver.controller.stop()
        compare(testDriver.controller.connectionState, "Disconnected")
        compare(testDriver.controller.prototypeProtectionEnabled, false)
        compare(testDriver.controller.canStart, true)
    }

    // The activation form gates on the key's own checksum, so a mistyped key
    // never becomes a request. The grammar lives in C++; this checks that the
    // form asks it rather than guessing.
    function test_accessKeyFormGatesOnTheParser() {
        prepareEmptyKeyForm()
        const field = findChild(accessKeyDialog, "accessKeyField")
        const button = findChild(accessKeyDialog, "activateButton")
        verify(field !== null)
        verify(button !== null)

        const controller = testDriver.controller
        const canonical = controller.formatAccessKeyInput(
            "G0041061050R3GG28A1C60T3GFSC0721S0ZCE7DW")
        compare(canonical, "G004-1061-050R-3GG2-8A1C-60T3-GFSC-0721-S0ZC-E7DW")
        compare(canonical.length, 49)
        compare(controller.accessKeyInputLength(), 62)

        // Foreign punctuation is retained for rejection, never silently
        // removed to turn a damaged paste into an activation request.
        const damaged = "\"g0041061 050r-3gg28a1c*60t3gfsc0721s0zce7dw\""
        accessKeyDialog.keyText = controller.formatAccessKeyInput(damaged)
        compare(accessKeyDialog.keyText, damaged)
        compare(accessKeyDialog.keyComplete, false)
        // keyRejected is the complete-length checksum hint; malformed text
        // can have another length and must still never reach activation.
        compare(accessKeyDialog.keyRejected, false)
        compare(button.enabled, false)
        const activationsBeforeDamagedSubmit = testDriver.activationCallCount()
        accessKeyDialog.submit()
        compare(testDriver.activationCallCount(), activationsBeforeDamagedSubmit)

        // Human separators and case alone preserve the complete key.
        accessKeyDialog.keyText = controller.formatAccessKeyInput(
            "\"g0041061 050r-3gg28a1c 60t3gfsc0721s0zce7dw\"")
        compare(accessKeyDialog.keyText, canonical)
        compare(accessKeyDialog.keyComplete, true)
        compare(accessKeyDialog.keyRejected, false)
        compare(button.enabled, true)

        // One wrong character. The checksum catches it here, so nothing is
        // sent and the user is told which way it failed.
        accessKeyDialog.keyText = controller.formatAccessKeyInput(
            "G0041061050R3GG28A1C60T3GFSC0721S0ZCE7DZ")
        compare(accessKeyDialog.keyComplete, false)
        compare(accessKeyDialog.keyRejected, true)
        compare(button.enabled, false)

        // The longer key carries two addresses. Wrapped paste still passes
        // the same parser and the last partial group remains visible.
        accessKeyDialog.keyText = controller.formatAccessKeyInput(
            "g004-1061-050r-3gg2-8a1c-60t3-gfsc-0721-s0zf\n336s-0k06-xxde-y0")
        compare(accessKeyDialog.keyText.length, controller.accessKeyInputLength())
        compare(accessKeyDialog.keyComplete, true)
        compare(accessKeyDialog.keyRejected, false)
        compare(button.enabled, true)

        // Half typed: not usable, but not complained about either.
        accessKeyDialog.keyText = controller.formatAccessKeyInput("G0041061")
        compare(accessKeyDialog.keyComplete, false)
        compare(accessKeyDialog.keyRejected, false)
        compare(button.enabled, false)
    }

    function test_unsupportedInviteRequiresProviderAccessKey() {
        prepareEmptyKeyForm()
        const controller = testDriver.controller
        const button = findChild(accessKeyDialog, "activateButton")
        const hint = findChild(accessKeyDialog, "accessKeyStatusReason")
        verify(button !== null && hint !== null)
        compare(findChild(accessKeyDialog, "friendInviteActivationHelp"), null)
        compare(findChild(accessKeyDialog, "devicePairingCode"), null)
        compare(controller.friendInviteTrialStatusSupported, false)
        compare(controller.applicationInviteRedemptionSupported, false)
        const inputs = ["inv_synthetic_friend", "https://t.me/fixture_bot?start=inv_synthetic",
                        "208H44RM2MB1E60S38DHR78Y3W69ABCDEFGHIJKL",
                        "\"208H44RM2MB1E60S38DHR78Y3W69ABCDEFGHIJKL\"", "devour://invite/synthetic"]
        for (let input of inputs) {
            accessKeyDialog.keyText = controller.formatAccessKeyInput(input)
            compare(controller.isCompleteAccessKey(accessKeyDialog.keyText), false)
            compare(accessKeyDialog.keyComplete, false)
            compare(button.enabled, false)
            verify(accessKeyDialog.inputGuidance.length > 0)
            compare(hint.text, accessKeyDialog.inputGuidance)
            compare(hint.textFormat, Text.PlainText)
            verify(!/\bbot\b|telegram|бот/i.test(hint.text))
            compare(controller.clientLifecycleBusy, false)
        }
        accessKeyDialog.keyText = controller.formatAccessKeyInput(
            "G0041061050R3GG28A1C60T3GFSC0721S0ZCE7DW")
        compare(accessKeyDialog.inputGuidance, "")
        compare(accessKeyDialog.keyComplete, true)
        compare(button.enabled, true)
    }

    function test_oldAccessKeyExplainsReplacementWithoutSendingAnything() {
        prepareEmptyKeyForm()
        const button = findChild(accessKeyDialog, "activateButton")
        const hint = findChild(accessKeyDialog, "accessKeyStatusReason")
        verify(button !== null && hint !== null)
        accessKeyDialog.keyText = testDriver.controller.formatAccessKeyInput(
            "208h44rm2mb1e60s38dhr78y3w69")
        compare(accessKeyDialog.keyComplete, false)
        compare(button.enabled, false)
        verify(hint.text.includes("old-format key"))
        verify(hint.text.includes("new key"))
        verify(!/\bbot\b|telegram|бот/i.test(hint.text))
        compare(hint.textFormat, Text.PlainText)
        compare(testDriver.controller.clientLifecycleBusy, false)
    }

    function prepareEmptyKeyForm() {
        accessKeyDialog.editingKey = false
        accessKeyDialog.addingAccount = false
        accessKeyDialog.replacingPendingKey = false
        accessKeyDialog.completingPending = false
        testDriver.setPairingUnenrolledFixture()
        tryCompare(testDriver.controller, "clientNeedsAccessKey", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
    }

    function test_trialLikeSubscriptionDoesNotEnableUnsupportedFriendStatus() {
        setSubscriptionFixture("active", 14 * 24 * 3600, true, false, false, true)
        verify(findChild(homePage, "subscriptionPlanTraffic").text.includes("10 GB"))
        compare(testDriver.controller.friendInviteTrialStatusSupported, false)
        compare(testDriver.controller.applicationInviteRedemptionSupported, false)
        compare(findChild(homePage, "trialBStatus"), null)
        compare(findChild(homePage, "trialBCountdown"), null)
    }

    function test_connectAndDisconnectThroughFakeAgent() {
        const connectionButton = findChild(homePage, "connectionButton")
        verify(connectionButton !== null)

        connectionButton.clicked()

        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(homePage.protectedConnection, true)
        compare(testDriver.controller.activeCandidateId, "qml-primary")
        verify(testDriver.hasAgentEvent("kill-switch:on"))
        verify(testDriver.hasAgentEvent("connect:qml-primary"))

        connectionButton.clicked()

        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(homePage.protectedConnection, false)
        verify(testDriver.hasAgentEvent("disconnect:qml-primary"))
        verify(testDriver.hasAgentEvent("kill-switch:off"))
    }

    function test_managedProtocolHardPinReachesController() {
        signedCatalogDrawer.catalogEnforced = false
        signedCatalogDrawer.protocolPinned = true
        signedCatalogDrawer.protocolIndex = 2
        compare(
            signedCatalogDrawer.selectedProtocolCatalogCode,
            "xray")
        compare(signedCatalogDrawer.protocolSummary, "VLESS / Reality")
        verify(signedCatalogDrawer.applyManagedProtocolPin())
        compare(testDriver.controller.managedProtocolPin, "xray")
        compare(testDriver.controller.eligibleCandidateCount, 1)

        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(testDriver.controller.activeCandidateId, "qml-xray")
        compare(testDriver.controller.activeProtocol, "xray_client")
        compare(testDriver.controller.activeProtocolName, "VLESS / Reality")

        verify(!testDriver.controller.setManagedProtocolPin("wireguard"))
        compare(
            testDriver.controller.routePreferenceError,
            "connection_locked")
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        verify(testDriver.controller.setManagedProtocolPin(""))
        compare(testDriver.controller.eligibleCandidateCount, 4)
    }

    // A protocol chosen while connected is applied at once by reconnecting
    // through it; Home shows the route in use and this connection's traffic.
    function protectionReconnectModes() {
        return [{ tag: "no_blocking", mode: "no_blocking" },
            { tag: "normal", mode: "normal" },
            { tag: "strict", mode: "strict" }]
    }

    function useProtectionMode(mode) {
        if (mode === "no_blocking") testDriver.setProtectionNoBlockingFixture()
        else testDriver.setProtectionFixture(mode === "strict")
        tryCompare(testDriver.controller.protectionController, "available", true)
        tryCompare(testDriver.controller.protectionController, "mode", mode)
        tryCompare(testDriver.controller.protectionController, "busy", false)
    }

    function test_protocolChangeWhileConnectedReconnects_data() {
        return protectionReconnectModes()
    }

    function test_protocolChangeWhileConnectedReconnects(data) {
        homeRoute.catalogEnforced = false
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        useProtectionMode(data.mode)
        compare(findChild(homePage, "trafficStatistics").visible, true)
        const activeRoute = findChild(homePage, "routeCardDetail")
        verify(activeRoute !== null)
        compare(activeRoute.text, testDriver.controller.activeRouteSummary)

        homeRoute.protocolPinned = true
        homeRoute.protocolIndex = 2
        verify(homeRoute.protocolChoiceChanged())
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(testDriver.controller.managedProtocolPin, "xray")
        compare(testDriver.controller.activeCandidateId, "qml-xray")
        compare(homeRoute.protocolPinned, true)
        compare(homeRoute.protocolIndex, 2)
        verify(!testDriver.hasAgentEvent("kill-switch:off"))
        compare(findChild(connectionPage, "protocolReconnectBlocked").visible, false)

        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        verify(testDriver.hasAgentEvent("kill-switch:off"))
        compare(findChild(homePage, "trafficStatistics").visible, false)
        verify(testDriver.controller.setManagedProtocolPin(""))
    }

    function test_entryApplyWhileProtectedReconnects_data() {
        return protectionReconnectModes()
    }

    function test_entryApplyWhileProtectedReconnects(data) {
        homeRoute.catalogEnforced = false
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        useProtectionMode(data.mode)
        entryPage.resetDraft()
        entryPage.draftMode = "server"
        entryPage.draftServerCode = "EFX-01"
        compare(entryPage.editable, true)
        verify(findChild(entryPage, "applyEntrySelection").enabled)
        entryPage.apply()
        compare(entryPage.applyRejected, false)
        tryCompare(testDriver.controller, "activeCandidateId", "qml-xray")
        tryCompare(testDriver.controller, "connectionState", "Online")
        verify(!testDriver.hasAgentEvent("kill-switch:off"))
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        verify(testDriver.hasAgentEvent("kill-switch:off"))
        verify(testDriver.controller.setEntryPool([]))
        homeRoute.entryMode = "auto"
        homeRoute.serverCode = ""
    }

    function test_protocolChangeRejectsBeforeStopAndRestoresUi() {
        homeRoute.catalogEnforced = false
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(testDriver.controller.activeCandidateId, "qml-primary")

        // Through the settings card's own apply step (the picker calls it
        // right after the popup closes), so its refusal handling is covered.
        const protocolSection = findChild(connectionPage, "routeProtocolSettings")
        verify(protocolSection !== null)
        const rejection = findChild(connectionPage, "protocolChoiceRejected")
        verify(rejection !== null)
        compare(rejection.visible, false)
        homeRoute.protocolPinned = true
        homeRoute.protocolIndex = 4
        protocolSection.applyProtocolChoice()
        compare(protocolSection.protocolRejection, "no_eligible_candidate")

        // The refusal is explained where the choice was made, not silently
        // undone. The fixture page is hidden; show it for the visibility check.
        connectionPage.visible = true
        try {
            compare(rejection.visible, true)
            compare(rejection.text, "These entry points do not offer the chosen protocol. "
                + "Choose other entries or set the protocol to automatic.")
            compare(findChild(connectionPage, "protocolReconnectBlocked").visible, false)
        } finally {
            connectionPage.visible = false
        }

        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.activeCandidateId, "qml-primary")
        compare(testDriver.controller.managedProtocolPin, "")
        compare(testDriver.controller.routePreferenceError, "no_eligible_candidate")
        compare(homeRoute.protocolPinned, false)
        compare(homeRoute.protocolIndex, 0)
        verify(!testDriver.hasAgentEvent("disconnect:qml-primary"))
        // The rejected draft rolls back on its own settings surface. Home
        // continues describing the unchanged live tunnel, without a stale
        // route-selection error replacing its protection status.
        const protocolSetting = findChild(connectionPage, "tunnelProtocolSetting")
        const protocolChoice = findChild(connectionPage, "tunnelProtocolChoice")
        compare(protocolSetting.toggleChecked, false)
        compare(protocolChoice.currentIndex, 0)
        compare(testDriver.agentConnectCount(), 1)
        compare(findChild(homePage, "routeCardDetail").text,
            testDriver.controller.activeRouteSummary)
        compare(homePage.statusTitle, "Protected")
        compare(homePage.statusDetail, "Traffic is routed through the active entry")
        compare(countVisibleNamed(homePage, "lifecycleFailure"), 0)
        verifyQuietMain()

        // The next accepted choice (pinning the live protocol keeps the
        // tunnel) clears the explanation; dropping the pin keeps it clear.
        homeRoute.protocolPinned = true
        homeRoute.selectProtocolInUse()
        protocolSection.applyProtocolChoice()
        compare(protocolSection.protocolRejection, "")
        homeRoute.protocolPinned = false
        protocolSection.applyProtocolChoice()
        compare(protocolSection.protocolRejection, "")
        connectionPage.visible = true
        try {
            compare(rejection.visible, false)
        } finally {
            connectionPage.visible = false
        }
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.activeCandidateId, "qml-primary")
        compare(testDriver.agentConnectCount(), 1)
        verify(!testDriver.hasAgentEvent("disconnect:qml-primary"))
    }

    // A refusal on Exit points followed by an accepted choice on
    // Settings > Connection must not leave the old refusal on Exit points
    // (review-0436-r6 finding 1); neither may a route context the
    // controller has since reset.
    function test_protocolRefusalIsSharedByBothProtocolPickers() {
        homeRoute.catalogEnforced = false
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(testDriver.controller.activeCandidateId, "qml-primary")

        const exitsSection = findChild(locationsPage, "routeProtocolSettings")
        const settingsSection = findChild(connectionPage, "routeProtocolSettings")
        verify(exitsSection !== null)
        verify(settingsSection !== null)
        verify(exitsSection !== settingsSection)
        const exitsRejection = findChild(locationsPage, "protocolChoiceRejected")
        const settingsRejection = findChild(connectionPage, "protocolChoiceRejected")
        verify(exitsRejection !== null)
        verify(settingsRejection !== null)
        verify(exitsRejection !== settingsRejection)

        try {
            // Refused on Exit points: both pickers explain it.
            homeRoute.protocolPinned = true
            homeRoute.protocolIndex = 4
            exitsSection.applyProtocolChoice()
            compare(testDriver.controller.routePreferenceError, "no_eligible_candidate")
            compare(exitsSection.protocolRejection, "no_eligible_candidate")
            compare(settingsSection.protocolRejection, "no_eligible_candidate")
            compare(homeRoute.protocolPinned, false)
            locationsPage.visible = true
            connectionPage.visible = true
            try {
                // The section is shown for this profile, so the label's own
                // condition decides its visibility.
                verify(exitsSection.visible)
                verify(settingsSection.visible)
                compare(exitsRejection.visible, true)
                compare(settingsRejection.visible, true)
            } finally {
                locationsPage.visible = false
                connectionPage.visible = false
            }

            // Accepted on Settings > Connection: pinning the live protocol
            // keeps the tunnel and clears the refusal on Exit points too.
            homeRoute.protocolPinned = true
            homeRoute.selectProtocolInUse()
            settingsSection.applyProtocolChoice()
            compare(testDriver.controller.routePreferenceError, "")
            compare(settingsSection.protocolRejection, "")
            compare(exitsSection.protocolRejection, "")
            compare(homeRoute.protocolPinned, true)
            locationsPage.visible = true
            try {
                verify(exitsSection.visible)
                compare(exitsRejection.visible, false)
                compare(findChild(locationsPage, "protocolReconnectBlocked").visible, false)
            } finally {
                locationsPage.visible = false
            }
            compare(testDriver.controller.connectionState, "Online")
            compare(testDriver.controller.activeCandidateId, "qml-primary")
            compare(testDriver.agentConnectCount(), 1)
            verify(!testDriver.hasAgentEvent("disconnect:qml-primary"))

            // Refused again. Stop keeps the explanation (the route is the same);
            // an accepted entry selection is another route, so it goes.
            homeRoute.protocolIndex = 4
            exitsSection.applyProtocolChoice()
            compare(testDriver.controller.routePreferenceError, "no_eligible_candidate")
            compare(exitsSection.protocolRejection, "no_eligible_candidate")
            compare(testDriver.controller.connectionState, "Online")
            // The real controller names the validated route by content.
            const route = testDriver.controller.routeValidationContext
            verify(route.length > 0)
            testDriver.controller.stop()
            tryCompare(testDriver.controller, "connectionState", "Disconnected")
            compare(testDriver.controller.routeValidationContext, route)
            compare(exitsSection.protocolRejection, "no_eligible_candidate")
            // ENX-02 offers the pinned WireGuard too.
            verify(homeRoute.applyEntrySelection("server", [], "ENX-02"))
            verify(testDriver.controller.routeValidationContext !== route)
            compare(testDriver.controller.routePreferenceError, "")
            compare(exitsSection.protocolRejection, "")
            compare(settingsSection.protocolRejection, "")
            // Going back to the earlier route does not revive it.
            verify(homeRoute.applyEntrySelection("auto", [], ""))
            compare(exitsSection.protocolRejection, "")
            compare(settingsSection.protocolRejection, "")
        } finally {
            if (testDriver.controller.connectionState !== "Disconnected") {
                testDriver.controller.stop()
                tryCompare(testDriver.controller, "connectionState", "Disconnected")
            }
            verify(testDriver.controller.setEntryPool([]))
            homeRoute.entryMode = "auto"
            homeRoute.poolCodes = []
            homeRoute.serverCode = ""
            verify(testDriver.controller.setManagedProtocolPin(""))
        }
    }

    // The refusal belongs to the route the controller validated it against
    // (review-0437-qml): another source, applied profile, exit constraint or
    // entry selection clears it for good, while a later controller event
    // that only clears the shared route error (an earlier protected reconnect
    // confirmed late) or re-publishes the same route keeps the explanation of
    // the newer refusal. The protected-reconnect warning follows the same
    // route and goes once the controller confirms that reconnect.
    function test_protocolRefusalFollowsItsRoute() {
        refusalController.poolSourceActive = false
        refusalController.entryServers = [{ "code": "EAX-01", "protocols": ["wireguard"] }]
        refusalController.validatedCandidates = [["wireguard", "EAX-01"]]
        refusalController.entryPool = []
        refusalController.exitEntries = []
        refusalController.protectedReconnectUnsupported = false
        refusalController.routePreferenceError = ""
        refusalController.reconnects = 0
        refusalController.entryReconnects = 0
        refusalRoute.entryMode = "auto"
        refusalRoute.poolCodes = []
        refusalRoute.serverCode = ""
        refusalRoute.protocolPinned = false
        refusalRoute.protocolIndex = 0
        refusalRoute.acceptCurrentProtocolChoice()
        refusalPickers.visible = true
        try {
            checkProtocolRefusalFollowsItsRoute()
        } finally {
            refusalPickers.visible = false
        }
    }

    function checkProtocolRefusalFollowsItsRoute() {
        const labels = []
        for (const section of [refusalExits, refusalSettings]) {
            const rejected = findChild(section, "protocolChoiceRejected")
            const blocked = findChild(section, "protocolReconnectBlocked")
            verify(rejected !== null)
            verify(blocked !== null)
            labels.push({ "rejected": rejected, "blocked": blocked })
        }
        verify(labels[0].rejected !== labels[1].rejected)
        function expectShown(code) {
            compare(refusalExits.protocolRejection, code)
            compare(refusalSettings.protocolRejection, code)
            for (const label of labels) {
                compare(label.rejected.visible, code !== "protection_reconnect_unsupported")
                compare(label.blocked.visible, code === "protection_reconnect_unsupported")
            }
        }
        function expectCleared() {
            compare(refusalExits.protocolRejection, "")
            compare(refusalSettings.protocolRejection, "")
            for (const label of labels) {
                compare(label.rejected.visible, false)
                compare(label.blocked.visible, false)
            }
        }
        // OpenVPN (index 4) or VLESS / Reality (index 2) from Exit points.
        function choose(index, error) {
            refusalRoute.protocolPinned = true
            refusalRoute.protocolIndex = index
            refusalExits.applyProtocolChoice()
            compare(refusalController.routePreferenceError, error)
            compare(refusalRoute.protocolPinned, false)
            expectShown(error)
        }

        // A late clear of the shared controller error, then the same route
        // published and validated again (new arrays, new translation).
        choose(4, "no_eligible_candidate")
        const route = refusalController.routeValidationContext
        refusalController.routePreferenceError = ""
        refusalController.connectionChanged()
        refusalController.entryServers = [{ "code": "EAX-01", "protocols": ["wireguard"] }]
        refusalController.validatedCandidates = [["wireguard", "EAX-01"]]
        ++refusalController.translationRevision
        wait(0)
        compare(refusalController.routeValidationContext, route)
        compare(refusalExits.protocolRejection, "no_eligible_candidate")
        for (const label of labels) compare(label.rejected.visible, true)

        // The own-servers source replaces the route; returning to the
        // operator route does not revive the old refusal.
        refusalController.poolSourceActive = true
        expectCleared()
        refusalController.poolSourceActive = false
        expectCleared()

        // A newer profile published before the controller applies it (the
        // validator still has the old candidates) keeps the refusal; once
        // the controller applies it, the refusal goes.
        choose(4, "no_eligible_candidate")
        refusalController.entryServers = [{ "code": "EAX-01", "protocols": ["wireguard", "openvpn"] }]
        expectShown("no_eligible_candidate")
        refusalController.validatedCandidates = [["wireguard", "EAX-01"], ["openvpn", "EAX-01"]]
        expectCleared()

        // OpenVPN only through EAX-02, which the chosen exit does not reach;
        // choosing an exit that does lifts the constraint and the refusal.
        refusalController.validatedCandidates = [["wireguard", "EAX-01"], ["openvpn", "EAX-02"]]
        refusalController.exitEntries = ["EAX-01"]
        choose(4, "no_eligible_candidate")
        refusalController.exitEntries = []
        expectCleared()

        // An accepted entry selection.
        refusalController.exitEntries = ["EAX-01"]
        choose(4, "no_eligible_candidate")
        verify(refusalRoute.applyEntrySelection("server", [], "EAX-01"))
        compare(refusalController.entryReconnects, 1)
        expectCleared()
        refusalController.entryPool = []
        refusalController.exitEntries = []

        // The protected-reconnect warning: kept by a re-publication, gone when
        // the controller confirms that reconnect, and gone on another source.
        refusalController.validatedCandidates = [["wireguard", "EAX-01"], ["xray", "EAX-01"]]
        refusalController.protectedReconnectUnsupported = true
        choose(2, "protection_reconnect_unsupported")
        refusalController.connectionChanged()
        expectShown("protection_reconnect_unsupported")
        refusalController.routePreferenceError = ""
        refusalController.connectionChanged()
        for (const label of labels) compare(label.blocked.visible, false)
        choose(2, "protection_reconnect_unsupported")
        refusalController.poolSourceActive = true
        expectCleared()
        refusalController.poolSourceActive = false
        expectCleared()
        compare(refusalController.reconnects, 6)
    }

    // Pinning the protocol the tunnel already uses, or dropping the pin, keeps
    // the tunnel; the failover scope changes at once, before any Stop.
    function test_protocolPinOfLiveProtocolKeepsTunnel() {
        homeRoute.catalogEnforced = false
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(testDriver.controller.activeCandidateId, "qml-primary")
        compare(testDriver.controller.eligibleCandidateCount, 4)

        homeRoute.protocolPinned = true
        homeRoute.protocolIndex = 0
        verify(homeRoute.protocolChoiceChanged())
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.activeCandidateId, "qml-primary")
        compare(testDriver.controller.managedProtocolPin, "wireguard")
        // Live scope: only the two WireGuard candidates remain for failover.
        compare(testDriver.controller.eligibleCandidateCount, 2)
        compare(homeRoute.protocolPinned, true)
        compare(homeRoute.protocolIndex, 0)
        verify(!testDriver.hasAgentEvent("disconnect:qml-primary"))

        homeRoute.protocolPinned = false
        verify(homeRoute.protocolChoiceChanged())
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.managedProtocolPin, "")
        compare(testDriver.controller.eligibleCandidateCount, 4)
        compare(homeRoute.protocolPinned, false)
        verify(!testDriver.hasAgentEvent("disconnect:qml-primary"))

        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(testDriver.controller.eligibleCandidateCount, 4)
    }

    function test_protocolChangeRejectedWhileBusyAndCancelWins() {
        verify(testDriver.reconnectDuringConnectingSignal("xray"))
        compare(testDriver.controller.routePreferenceError, "connection_locked")
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")

        testDriver.reset()
        homeRoute.acceptCurrentProtocolChoice()
        verify(testDriver.cancelDuringConnectingSignal())
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        // Connecting is published before native admission. Cancel fences
        // that admission, so there is no connected primary to disconnect.
        compare(testDriver.agentConnectCount(), 0)
        verify(!testDriver.hasAgentEvent("connect:qml-primary"))
        verify(!testDriver.hasAgentEvent("disconnect:qml-primary"))
        compare(testDriver.controller.prototypeProtectionEnabled, false)
        compare(testDriver.controller.canDisconnect, false)
        compare(testDriver.controller.canStart, true)
        compare(testDriver.connectionRequested(), false)
        const eventsAfterCancel = testDriver.agentEventCount()
        wait(100)
        compare(testDriver.controller.connectionState, "Disconnected")
        compare(testDriver.agentConnectCount(), 0)
        compare(testDriver.agentEventCount(), eventsAfterCancel)
    }

    function test_repeatedClickWhileStoppingCannotStart() {
        verify(testDriver.stopThenStartDuringConnectingSignal())
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        tryCompare(testDriver.controller, "stopping", false)
        compare(testDriver.controller.connectionState, "Disconnected")
    }

    function test_serverDescriptionsFollowLanguageAtNarrowWidths() {
        const entryText = "Entry description with a long secondary line"
        const exitText = "Exit description with a long secondary line"
        const previousMode = entryPage.draftMode
        try {
            testDriver.setDescriptionTestLanguage("en")
            verify(testDriver.controller.setEntryPool(["ENX-01"]))
            testDriver.controller.start()
            tryCompare(testDriver.controller, "activeEntryCode", "ENX-01")
            tryCompare(testDriver.controller, "connectionState", "Online")
            tryCompare(findChild(homePage, "routeCardEntryDescription"), "text", entryText)
            tryCompare(findChild(homePage, "routeCardExitDescription"), "text", exitText)
            verify(findChild(homePage, "routeCardEntryDescription").visible)
            verify(findChild(homePage, "routeCardExitDescription").visible)

            for (const width of [360, 440]) {
                resizeTestViewport(width, 800)
                entryPage.visible = true
                entryPage.draftMode = "server"
                tryVerify(() => {
                    const description = findChild(entryPage, "entryServerDescription")
                    return description && description.visible && description.text === entryText
                })
                const entryName = findChild(entryPage, "entryServerName")
                verify(entryName.visible && !entryName.truncated)
                compare(findChild(entryPage, "entryServerDescription").elide, Text.ElideRight)
                testDriver.setDescriptionTestLanguage("ru")
                tryVerify(() => findChild(entryPage, "entryServerDescription")?.text === "Google via EU")
                entryPage.visible = false

                locationsPage.visible = true
                const exit = findChild(locationsPage, "location_all")
                verify(exit !== null)
                const exitName = findChild(exit, "exitServerName")
                verify(exitName.visible && !exitName.truncated)
                const exitDescription = findChild(exit, "exitServerDescription")
                verify(exitDescription.visible)
                compare(exitDescription.text, "Exit via EU")
                compare(exitDescription.elide, Text.ElideRight)
                testDriver.setDescriptionTestLanguage("en")
                tryVerify(() => findChild(findChild(locationsPage, "location_all"),
                    "exitServerDescription")?.text === exitText)
                locationsPage.visible = false
            }

            testDriver.setDescriptionTestLanguage("ru")
            tryCompare(findChild(homePage, "routeCardEntryDescription"), "text", "Google via EU")
            compare(findChild(homePage, "routeCardExitDescription").text, "Exit via EU")
            testDriver.setDescriptionTestLanguage("fr")
            tryCompare(findChild(homePage, "routeCardEntryDescription"), "text", entryText)
            compare(findChild(homePage, "routeCardExitDescription").text, exitText)
            testDriver.controller.stop()
            tryCompare(testDriver.controller, "connectionState", "Disconnected")
        } finally {
            entryPage.draftMode = previousMode
            entryPage.visible = false
            locationsPage.visible = false
            testDriver.setDescriptionTestLanguage("")
        }
    }

    function test_entryServersComeFromTheActivePlanOnly() {
        const servers = testDriver.controller.entryServers
        compare(servers.length, 3)
        compare(signedCatalogDrawer.entryServers.length, 3)
        compare(signedCatalogDrawer.exitOptions.length, 2)
        compare(signedCatalogDrawer.deviceExits.current, "all")
        compare(testDriver.controller.exitRegion, "")

        verify(testDriver.controller.setEntryPool([servers[1].code]))
        compare(testDriver.controller.eligibleCandidateCount, 1)
        verify(!testDriver.controller.setEntryPool(["not-in-plan"]))
        compare(testDriver.controller.routePreferenceError, "unknown_entry")
        verify(testDriver.controller.setEntryPool([]))
        compare(testDriver.controller.eligibleCandidateCount, 4)
    }

    function test_uncomposedByosIsFailClosed() {
        const setting = findChild(connectionPage, "customServerSetting")
        verify(setting !== null)
        compare(setting.actionEnabled, false)
        compare(setting.actionText, "UNAVAILABLE")
    }

    function test_openVpnLanLivesInsideConnectionSettings() {
        verify(findChild(homePage, "openVpnLanButton") === null)
        verify(findChild(homePage, "openVpnLanSetting") === null)

        // Home keeps a single way into route settings: the route card.
        const settingsButton = findChild(homePage, "advancedRouteButton")
        verify(settingsButton !== null)
        compare(settingsButton.enabled, true)

        const setting = findChild(connectionPage, "openVpnLanSetting")
        verify(setting !== null)
        compare(setting.title, "Additional VPN tunnels")
        compare(setting.actionText, "CONFIGURE")
        compare(connectionPage.lanVpnSupported, !Theme.mobilePlatform)
        compare(setting.subtitle, homeRoute.lanVpnSummary)

        signedCatalogDrawer.catalogEnforced = false
        signedCatalogDrawer.protocolPinned = true
        signedCatalogDrawer.protocolIndex = 4
        compare(
            signedCatalogDrawer.selectedProtocolCatalogCode,
            "openvpn")

        const connectionButton = findChild(homePage, "connectionButton")
        connectionButton.clicked()
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(settingsButton.enabled, true)
        compare(setting.actionEnabled, true)

        connectionButton.clicked()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
    }

    function test_settingsDoesNotDuplicateServerNavigation() {
        compare(findChild(settingsPage, "serversSettingsRow"), null)
        compare(findChild(settingsPage, "locationsSettingsRow"), null)
        compare(findChild(settingsPage, "serverDirectorySettingsRow"), null)
        verify(findChild(settingsPage, "connectionSettingsRow") !== null)
    }

    function test_temporaryExitShowsOnlyFreshDifferentAuthoritativeCountry() {
        testDriver.setChosenExitRegion("pl")
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "exitRegion", "pl")
        const button = findChild(homePage, "connectionButton")
        button.clicked()
        tryCompare(testDriver.controller, "connectionState", "Online")
        const hint = findChild(homePage, "temporaryExitCountry")
        testDriver.submitExitProof("dk")
        compare(testDriver.controller.temporaryExitRegion, "dk")
        compare(hint.visible, true)
        compare(hint.text, "Temporarily: " + testDriver.controller.countryName("dk"))
        compare(testDriver.controller.exitRegion, "pl")
        const card = findChild(homePage, "advancedRouteButton")
        tryVerify(() => card.text.includes(testDriver.controller.countryName("pl")))
        verify(hint.width > 0 && hint.width < 440)
        verify(hint.mapToItem(homePage, 0, hint.height).y <= 800)
        for (const missingStatistics of [false, true]) {
            testDriver.submitUnknownExitTelemetry(missingStatistics)
            compare(testDriver.controller.temporaryExitRegion, "")
            compare(hint.visible, false)
            compare(testDriver.controller.connectionState, "Online")
            testDriver.submitExitProof("dk")
            compare(hint.visible, true)
        }
        for (const sample of [ ["dk", false, true, true], ["dk", true, false, true],
                              ["dk", true, true, false], ["pl", true, true, true],
                              ["DK", true, true, true], ["d1", true, true, true], ["", true, true, true] ]) {
            testDriver.submitExitProof(sample[0], sample[1], sample[2], sample[3])
            compare(testDriver.controller.temporaryExitRegion, "")
            compare(hint.visible, false)
        }
        testDriver.submitExitProof("dk")
        button.clicked()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(testDriver.controller.temporaryExitRegion, "")
        compare(hint.visible, false)
        testDriver.setChosenExitRegion("")
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "exitRegion", "")
    }

    function test_failedInternetCheckKeepsConnectedBadgeUntilFreshSuccess() {
        const controller = testDriver.controller
        const detail = findChild(homePage, "homeStatusDetail")
        const hint = "Internet check is failing. The VPN connection is kept."
        controller.start()
        tryCompare(controller, "connectionState", "Online")
        compare(controller.egressCheckFailing, false)
        const activeCandidate = controller.activeCandidateId
        const eventsBeforeCheck = testDriver.agentEventCount()
        compare(homePage.stateBadge, "CONNECTED")
        verify(visibleTextContains(homePage, "CONNECTED"))
        verify(!visibleTextContains(homePage, hint))

        testDriver.submitFailedEgressCheck()
        tryCompare(controller, "egressCheckFailing", true)
        compare(controller.connectionState, "Online")
        compare(controller.activeCandidateId, activeCandidate)
        compare(testDriver.agentEventCount(), eventsBeforeCheck)
        compare(homePage.stateBadge, "CONNECTED")
        verify(visibleTextContains(homePage, "CONNECTED"))
        tryCompare(detail, "text", hint)
        verify(detail.visible)
        verify(visibleTextContains(homePage, hint))

        // An old successful check cannot clear the observed failure.
        testDriver.submitExitProof("", false)
        compare(controller.egressCheckFailing, true)
        compare(controller.connectionState, "Online")
        compare(detail.text, hint)
        verify(visibleTextContains(homePage, "CONNECTED"))

        testDriver.submitExitProof("")
        tryCompare(controller, "egressCheckFailing", false)
        compare(controller.connectionState, "Online")
        compare(controller.activeCandidateId, activeCandidate)
        compare(testDriver.agentEventCount(), eventsBeforeCheck)
        compare(homePage.stateBadge, "CONNECTED")
        verify(visibleTextContains(homePage, "CONNECTED"))
        verify(detail.text !== hint)
        verify(!visibleTextContains(homePage, hint))
    }

    function test_exitCountryUsesBundledBitmapFlag() {
        testDriver.setChosenExitRegion("pl")
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "exitRegion", "pl")
        const flag = findChild(homePage, "exitCountryFlag")
        const placeholder = findChild(homePage, "exitCountryPlaceholder")
        verify(flag !== null)
        verify(placeholder !== null)
        tryCompare(homeRoute, "currentExitRegion", "pl")
        compare(testDriver.controller.countryName("pl", false), "Poland")
        tryCompare(homePage, "exitFlag", "qrc:/devour/flags/pl.png")
        tryCompare(flag, "status", Image.Ready)
        verify(flag.visible)
        verify(!placeholder.visible)
        verify(flag.sourceSize.width > 0 && flag.sourceSize.height > 0)
        compare(testDriver.controller.flagSource("unknown"), "")
        compare(testDriver.controller.flagSource("../pl"), "")
        testDriver.setChosenExitRegion("")
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "exitRegion", "")
    }

    function test_firstTouchStartsAndStopsConnection() {
        const power = findChild(homePage, "connectionButton")
        verify(power !== null)
        verify(power.enabled)
        homePage.forceActiveFocus()
        verify(!power.activeFocus)
        const before = testDriver.agentEventCount()
        const x = power.width / 2
        const y = power.height / 2
        touchEvent(power).press(0, power, x, y).commit()
        compare(testDriver.agentEventCount(), before)
        touchEvent(power).release(0, power, x, y).commit()
        tryCompare(testDriver.controller, "connectionState", "Online")
        verify(testDriver.agentEventCount() > before)
        wait(120)
        homePage.forceActiveFocus()
        touchEvent(power).press(0, power, x, y).commit()
        touchEvent(power).release(0, power, x, y).commit()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
    }

    function test_probeWarningIsNotShownOnHome() {
        verify(!visibleTextContains(homePage, "Проверочный сайт не отвечает"))
        verify(!visibleTextContains(homePage, "Checking site"))
        verify(!visibleTextContains(homePage, "check site"))
    }

    function test_trafficUnitsAndResetOnNewTunnel() {
        const connectionButton = findChild(homePage, "connectionButton")
        const statistics = findChild(homePage, "trafficStatistics")
        connectionButton.clicked()
        tryCompare(testDriver.controller, "connectionState", "Online")

        const zeroTraffic = "Received " + homePage.formatBytes(0)
            + "  ·  Sent " + homePage.formatBytes(0)
        tryCompare(statistics, "text", zeroTraffic)

        testDriver.setTrafficWithoutPolling(1536, 1048576)
        compare(statistics.text, zeroTraffic)
        tryCompare(
            statistics,
            "text",
            "Received " + homePage.formatBytes(1536)
                + "  ·  Sent " + homePage.formatBytes(1048576),
            2500)

        connectionButton.clicked()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(statistics.visible, false)

        connectionButton.clicked()
        tryCompare(testDriver.controller, "connectionState", "Online")
        tryCompare(statistics, "text", zeroTraffic)
    }

    function test_warmStandbyReadyStatusAndStopDropsBoth() {
        testDriver.useMultiTunnelAgent()
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        tryCompare(testDriver.controller, "standbyState", "Ready")

        compare(testDriver.controller.activeCandidateId, "qml-primary")
        compare(testDriver.controller.standbyRouteSummary, "ENX-02 (WireGuard)")
        compare(findChild(homePage, "standbyStatus").text,
            (homePage.mobilePlatform ? "Reserve ready: ENX-02 (WireGuard)" : "Reserve: ENX-02 (WireGuard) ready"))
        verify(testDriver.hasAgentEvent("prepare-standby:qml-backup"))
        compare(testDriver.controller.tunnelPaths.length, 2)

        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(testDriver.controller.tunnelPaths.length, 0)
        verify(testDriver.hasAgentEvent("drop-standby:qml-backup"))
        verify(testDriver.hasAgentEvent("destroy:qml-primary"))
    }

    function test_warmStandbyPromotionResetsTrafficGeneration() {
        testDriver.useMultiTunnelAgent()
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        tryCompare(testDriver.controller, "standbyState", "Ready")

        testDriver.setReserveTrafficWithoutPolling(9000000, 8000000)
        testDriver.setTraffic(4096, 8192)
        const statistics = findChild(homePage, "trafficStatistics")
        tryCompare(testDriver.controller, "sessionReceivedBytes", 4096)
        tryCompare(testDriver.controller, "sessionSentBytes", 8192)
        verify(statistics.text.indexOf(homePage.formatBytes(4096)) >= 0)
        verify(statistics.text.indexOf(homePage.formatBytes(8192)) >= 0)

        testDriver.submitHardFailure()
        tryCompare(testDriver.controller, "activeCandidateId", "qml-backup")
        tryCompare(testDriver.controller, "connectionState", "Online")
        verify(testDriver.hasAgentEvent("promote:qml-primary->qml-backup"))
        compare(testDriver.controller.sessionReceivedBytes, 0)
        compare(testDriver.controller.sessionSentBytes, 0)
        verify(statistics.text.indexOf(homePage.formatBytes(0)) >= 0)

        testDriver.setTraffic(2048, 1024)
        tryCompare(testDriver.controller, "sessionReceivedBytes", 2048)
        tryCompare(testDriver.controller, "sessionSentBytes", 1024)
        verify(statistics.text.indexOf(homePage.formatBytes(2048)) >= 0)
        verify(statistics.text.indexOf(homePage.formatBytes(1024)) >= 0)
    }

    function test_peerRxStallPromotesReadyReserveAtConservativeThreshold() {
        testDriver.usePeerCounterClock()
        testDriver.useMultiTunnelAgent()
        testDriver.controller.start()
        tryCompare(testDriver.controller, "online", true)
        tryCompare(testDriver.controller, "standbyState", "Ready")
        testDriver.peerCounterSample(0, 100, 100, 1)
        for (let step = 1; step < 12; ++step) {
            testDriver.peerCounterSample(5, 100, 100 + step * 256, 1)
            compare(testDriver.controller.activeCandidateId, "qml-primary")
        }
        testDriver.peerCounterSample(5, 100, 100 + 12 * 256, 1)
        compare(testDriver.controller.activeCandidateId, "qml-backup")
        compare(testDriver.controller.online, true)
        verify(testDriver.hasAgentEvent("promote:qml-primary->qml-backup"))
        verify(!testDriver.hasAgentEvent("kill-switch:off"))
    }

    function test_peerRxStallWithoutReserveFailureKeepsTruthfulProtectionAndStop_data() {
        return [
            {tag: "automatic-recovery-retains-protection", releaseFails: false},
            {tag: "explicit-release-failure-retains-protection", releaseFails: true}
        ]
    }

    function test_peerRxStallWithoutReserveFailureKeepsTruthfulProtectionAndStop(data) {
        testDriver.usePeerCounterClock()
        testDriver.failPeerStallReplacements(data.releaseFails)
        testDriver.controller.start()
        tryCompare(testDriver.controller, "online", true)
        testDriver.peerCounterSample(0, 100, 100, 1)
        for (let step = 1; step <= 12; ++step)
            testDriver.peerCounterSample(5, 100, 100 + step * 256, 1)
        compare(testDriver.controller.online, false)
        compare(testDriver.controller.connectionState, "OfflineProtected")
        compare(testDriver.controller.protectionState, "DegradedProtected")
        compare(testDriver.controller.trafficProtected, false)
        compare(testDriver.controller.prototypeProtectionEnabled, true)
        compare(testDriver.connectionRequested(), true)
        verify(testDriver.hasAgentEvent("disconnect:qml-primary"))
        verify(testDriver.hasAgentEvent("connect:qml-backup"))
        verify(testDriver.hasAgentEvent("connect:qml-xray"))
        verify(!testDriver.hasAgentEvent("connect:qml-awg"))
        compare(testDriver.agentEventOccurrences("kill-switch:off"), 0)
        testDriver.controller.stop()
        if (data.releaseFails) {
            tryCompare(testDriver.controller, "connectionState", "OfflineProtected")
            compare(testDriver.controller.prototypeProtectionEnabled, true)
            compare(testDriver.connectionRequested(), false)
            testDriver.controller.stop()
        }
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(testDriver.controller.prototypeProtectionEnabled, false)
        compare(testDriver.controller.trafficProtected, false)
        compare(testDriver.controller.canDisconnect, false)
        compare(testDriver.agentEventOccurrences("kill-switch:off"), data.releaseFails ? 2 : 1)
        compare(testDriver.connectionRequested(), false)
        const stoppedEvents = testDriver.agentEventCount()
        wait(100)
        compare(testDriver.agentEventCount(), stoppedEvents)
    }

    function test_peerCounterEpochAndInterfaceSourcesCannotTriggerOldWindow() {
        testDriver.usePeerCounterClock()
        testDriver.useMultiTunnelAgent()
        testDriver.controller.start()
        tryCompare(testDriver.controller, "online", true)
        testDriver.peerCounterSample(0, 100, 100, 1)
        for (let step = 1; step < 12; ++step)
            testDriver.peerCounterSample(5, 100, 100 + step * 256, 1)
        testDriver.peerCounterSample(5, 100, 100 + 12 * 256, 2)
        compare(testDriver.controller.activeCandidateId, "qml-primary")
        for (let step = 13; step <= 30; ++step)
            testDriver.peerCounterSample(5, 100, 100 + step * 256, 2, true)
        compare(testDriver.controller.activeCandidateId, "qml-primary")
        verify(!testDriver.hasAgentEvent("promote:qml-primary->qml-backup"))
    }

    function test_exitChangeWhileConnectedAppliesConstraintsBeforeReconnect_data() {
        return protectionReconnectModes()
    }

    function test_exitChangeWhileConnectedAppliesConstraintsBeforeReconnect(data) {
        testDriver.useMultiTunnelAgent()
        resetExitToAll()
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        tryCompare(testDriver.controller, "standbyState", "Ready")
        useProtectionMode(data.mode)
        compare(testDriver.controller.activeCandidateId, "qml-primary")
        compare(testDriver.controller.standbyRouteSummary, "ENX-02 (WireGuard)")

        signedCatalogDrawer.selectExit("backup-only")
        waitForExitCurrent("backup-only")
        tryCompare(testDriver.controller, "connectionState", "Online")
        tryCompare(testDriver.controller, "activeCandidateId", "qml-backup")
        compare(testDriver.controller.eligibleCandidateCount, 1)
        compare(testDriver.controller.standbyEligibleCandidateCount, 1)
        verify(testDriver.hasAgentEvent("destroy:qml-primary"))
        verify(testDriver.hasAgentEvent("prepare:qml-backup"))
        verify(testDriver.hasAgentEvent("activate:qml-backup"))
        verify(!testDriver.hasAgentEvent("prepare-standby:qml-primary"))
        verify(!testDriver.hasAgentEvent("kill-switch:off"))
        compare(testDriver.controller.homeActionError, "")

        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        verify(testDriver.hasAgentEvent("kill-switch:off"))
        testDriver.controller.selectExit("all")
        waitForExitCurrent("all")
    }

    function test_exitChangeNoEligiblePreservesWorkingPathAndUserPool() {
        testDriver.useMultiTunnelAgent()
        resetExitToAll()
        verify(testDriver.controller.setManagedProtocolPin("wireguard"))
        verify(testDriver.controller.setEntryPool(["ENX-01"]))
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(testDriver.controller.activeCandidateId, "qml-primary")
        const route = testDriver.controller.routeValidationContext

        const backupExit = signedCatalogDrawer.deviceExits.options.find(option => option.code === "backup-only")
        verify(backupExit !== undefined)
        compare(backupExit.compatible, false)
        compare(signedCatalogDrawer.exitSwitchEnabled, false)
        verify(!signedCatalogDrawer.exitOptions.some(option => option.code === "backup-only"))
        signedCatalogDrawer.selectExit("backup-only")
        compare(testDriver.controller.routePreferenceError, "")

        // A request from a stale picker must also be refused by the controller.
        testDriver.controller.selectExit("backup-only")
        compare(testDriver.controller.routePreferenceError, "no_eligible_candidate")
        compare(signedCatalogDrawer.deviceExits.current, "all")
        compare(signedCatalogDrawer.deviceExits.busy, false)
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.activeCandidateId, "qml-primary")
        compare(testDriver.controller.managedProtocolPin, "wireguard")
        compare(testDriver.controller.routeValidationContext, route)
        verify(!testDriver.hasAgentEvent("destroy:qml-primary"))
        verify(!testDriver.hasAgentEvent("prepare:qml-backup"))
        verify(!testDriver.hasAgentEvent("activate:qml-backup"))
        verify(!testDriver.hasAgentEvent("prepare-standby:qml-backup"))

        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        verify(testDriver.controller.setEntryPool([]))
        verify(testDriver.controller.setManagedProtocolPin(""))
        testDriver.controller.selectExit("all")
        waitForExitCurrent("all")
    }

    function test_standbyIgnoresActiveProtocolPinButHonorsEntryPool() {
        testDriver.useMultiTunnelAgent()
        verify(testDriver.controller.setManagedProtocolPin("xray"))
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(testDriver.controller.activeCandidateId, "qml-xray")
        tryCompare(testDriver.controller, "standbyState", "Ready")
        compare(testDriver.controller.standbyRouteSummary, "ENX-01 (WireGuard)")
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")

        verify(testDriver.controller.setManagedProtocolPin(""))
        verify(testDriver.controller.setEntryPool(["ENX-01"]))
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        tryCompare(testDriver.controller, "standbyState", "Unavailable")
        compare(testDriver.controller.standbyUnavailableReason, "user_pool")
        compare(findChild(homePage, "standbyStatus").text, "Reserve unavailable: only one selected entry")
    }

    function test_mixedStandbyShowsRealProtocolAndHonorsPoolWithPrimaryPin() {
        testDriver.useMultiTunnelAgentWithReserveProtocol("amneziawg")
        verify(testDriver.controller.setManagedProtocolPin("xray"))
        verify(testDriver.controller.setEntryPool(["EFX-01", "ENX-01"]))
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(testDriver.controller.activeCandidateId, "qml-xray")
        tryCompare(testDriver.controller, "standbyState", "Ready")
        compare(testDriver.controller.standbyEligibleCandidateCount, 3)
        compare(testDriver.controller.standbyRouteSummary, "ENX-01 (AmneziaWG)")
        compare(findChild(homePage, "standbyStatus").text,
            (homePage.mobilePlatform ? "Reserve ready: ENX-01 (AmneziaWG)" : "Reserve: ENX-01 (AmneziaWG) ready"))
        verify(testDriver.hasAgentEvent("prepare-standby:qml-awg"))
        verify(!testDriver.hasAgentEvent("prepare-standby:qml-backup"))
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")

        verify(testDriver.controller.setEntryPool(["EFX-01"]))
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        tryCompare(testDriver.controller, "standbyState", "Unavailable")
        compare(testDriver.controller.standbyUnavailableReason, "user_pool")
    }

    function test_awgActiveUsesAdvertisedWireGuardReserve() {
        testDriver.useMultiTunnelAgentWithReserveProtocol("WireGuard")
        verify(testDriver.controller.setManagedProtocolPin("amneziawg"))
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(testDriver.controller.activeCandidateId, "qml-awg")
        tryCompare(testDriver.controller, "standbyState", "Ready")
        compare(testDriver.controller.standbyRouteSummary, "ENX-02 (WireGuard)")
        verify(testDriver.hasAgentEvent("prepare-standby:qml-backup"))
    }

    function test_awgActiveReportsStandbyUnavailable() {
        testDriver.useMultiTunnelAgent()
        verify(testDriver.controller.setManagedProtocolPin("amneziawg"))
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(testDriver.controller.activeCandidateId, "qml-awg")
        tryCompare(testDriver.controller, "standbyState", "Unavailable")
        compare(testDriver.controller.standbyUnavailableReason,
            "active_awg_standby_unsupported")
        compare(findChild(homePage, "standbyStatus").text,
            "Reserve unavailable: active AmneziaWG cannot hand over safely yet")
    }

    // The word "Protected" is a claim about traffic containment. It must come
    // from the protection state, never from the connection state alone.
    function test_protectionStateBacksTheProtectedClaim() {
        compare(testDriver.controller.protectionState, "Unprotected")
        compare(testDriver.controller.trafficProtected, false)
        compare(testDriver.controller.tunnelPaths.length, 0)
        const routeDetail = findChild(homePage, "routeCardDetail")
        verify(routeDetail.visible)
        compare(routeDetail.text, homeRoute.entryStatusText + "  ·  " + homeRoute.protocolSummary)
        compare(findChild(homePage, "standbyStatus").visible, false)

        const connectionButton = findChild(homePage, "connectionButton")
        connectionButton.clicked()
        tryCompare(testDriver.controller, "connectionState", "Online")

        compare(testDriver.controller.protectionState, "Protected")
        compare(testDriver.controller.trafficProtected, true)
        compare(homePage.statusTitle, "Protected")

        // A single-tunnel backend holds exactly one path. The current route
        // card identifies that path and truthfully reports no reserve.
        compare(testDriver.controller.tunnelPaths.length, 1)
        compare(testDriver.controller.tunnelPaths[0].candidateId, "qml-primary")
        compare(testDriver.controller.tunnelPaths[0].state, "Active")
        compare(routeDetail.text, testDriver.controller.activeRouteSummary)
        verify(routeDetail.text.length > 0)
        compare(findChild(homePage, "standbyStatus").text,
            homePage.standbyUnavailableText(testDriver.controller.standbyUnavailableReason))
        verify(findChild(homePage, "standbyStatus").text.startsWith("Reserve unavailable"))
        compare(findChild(homePage, "standbyStatus").visible, true)

        connectionButton.clicked()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(testDriver.controller.protectionState, "Unprotected")
        compare(testDriver.controller.trafficProtected, false)
        compare(testDriver.controller.tunnelPaths.length, 0)
        compare(routeDetail.text, homeRoute.entryStatusText + "  ·  " + homeRoute.protocolSummary)
        compare(findChild(homePage, "standbyStatus").visible, false)
    }

    // OfflineProtected carries no traffic: it may not read as Protected, and
    // it may not read as Unprotected either while the block is holding.
    function test_offlineProtectedIsDegradedNotProtected() {
        testDriver.prepareOfflineThenRetry()
        const connectionButton = findChild(homePage, "connectionButton")

        connectionButton.clicked()
        tryCompare(
            testDriver.controller,
            "connectionState",
            "OfflineProtected")

        compare(testDriver.controller.protectionState, "DegradedProtected")
        compare(testDriver.controller.trafficProtected, false)
    }

    function test_hardFailureSelectsBackup() {
        const connectionButton = findChild(homePage, "connectionButton")
        connectionButton.clicked()
        tryCompare(testDriver.controller, "connectionState", "Online")

        testDriver.submitHardFailure()

        tryCompare(testDriver.controller, "activeCandidateId", "qml-backup")
        tryCompare(
            testDriver.controller,
            "connectionState",
            "Online")
        verify(testDriver.hasAgentEvent("disconnect:qml-primary"))
        verify(testDriver.hasAgentEvent("connect:qml-backup"))
    }

    function setMetadataFixture(id, revision, state, audience, locale) {
        tryCompare(testDriver.controller.metadataController, "busy", false)
        const beforeRefresh = testDriver.metadataRefreshCount()
        testDriver.setMetadataFixture(id, revision, state,
            audience || "22222222-2222-4222-8222-222222222222", locale || "ru")
        // Refresh can be coalesced for one second without setting busy yet.
        // Wait for the fake worker to run, then for UI delivery to finish.
        tryVerify(function() { return testDriver.metadataRefreshCount() > beforeRefresh }, 5000)
        tryCompare(testDriver.controller.metadataController, "busy", false)
        tryVerify(function() {
            const rows = testDriver.controller.metadataController.notices
            return rows.length === 1 && rows[0].id === id && rows[0].revision === revision
        })
    }

    function setSubscriptionFixture(state, paidInSeconds, fresh, unlimited, autoRenew, deviceLimit, audience) {
        const child = testDriver.controller.subscriptionController
        tryCompare(child, "busy", false)
        const before = testDriver.subscriptionRefreshCount()
        testDriver.setSubscriptionFixture(state, paidInSeconds, fresh, unlimited, autoRenew, deviceLimit,
            audience || "22222222-2222-4222-8222-222222222222")
        tryVerify(function() { return testDriver.subscriptionRefreshCount() > before }, 5000)
        tryCompare(child, "busy", false)
        if (!audience) {
            tryVerify(function() { return testDriver.controller.subscription.available === true })
        }
    }

    function test_subscriptionSignedCardRenewAndKeyNavigationAreSeparate() {
        setSubscriptionFixture("active", 172800, true, false, true, true)
        const status = testDriver.controller.subscription
        compare(status.signed, true)
        compare(status.fresh, true)
        compare(status.entitlementState, "active")
        compare(status.deviceLimit, 4)
        compare(Math.round((status.expiresAt - status.asOf) / 1000), 172800)
        const title = findChild(homePage, "subscriptionTitle")
        verify(title !== null && title.visible)
        compare(title.text, "<b>Signed plan</b>")
        compare(title.textFormat, Text.PlainText)
        verify(findChild(homePage, "subscriptionPaidExpiry").text.includes("until"))
        verify(findChild(homePage, "subscriptionPaidExpiry").text.includes(
            status.expiresAt.toLocaleDateString(Qt.locale(), Locale.ShortFormat)))
        // The compact card retains plan/traffic/renewal. Detailed publication
        // facts remain available on its typed controller status.
        compare(status.autoRenew, true)
        verify(status.asOf instanceof Date && !isNaN(status.asOf.getTime()))
        verify(findChild(homePage, "subscriptionPlanTraffic").text.includes("12 of 10 GB"))
        verify(findChild(homePage, "subscriptionDeviceTraffic").text.includes("2.0 GB"))
        compare(findChild(homePage, "subscriptionCard").usedFraction, 1)
        compare(testDriver.subscriptionDeliveryCount, 0)
        compare(subscriptionSink.messageCount, 0)
        compare(status.reminderStage, "T-3")
        compare(testDriver.controller.subscriptionController.reminder.available, true)
        verify(findChild(homePage, "subscriptionRenewButton").visible)
        verify(findChild(homePage, "subscriptionRenewButton").enabled)
        findChild(homePage, "subscriptionRenewButton").clicked()
        compare(testDriver.subscriptionOpenedUrlCount, 1)
        compare(testDriver.subscriptionOpenedUrl, "https://t.me/devour_fixture_bot?start=topup")
        compare(activationSpy.count, 0)
        findChild(homePage, "subscriptionKeyButton").clicked()
        compare(activationSpy.count, 1)
        testDriver.controller.metadataController.locale = "en"
        tryCompare(testDriver.controller.subscriptionController, "locale", "en")
        tryCompare(title, "text", "Signed plan English")
        compare(testDriver.subscriptionOpenedUrlCount, 1)
    }

    function test_subscriptionGraceSuspendedAndLegacyAreInformational() {
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        const candidate = testDriver.controller.activeCandidateId
        setSubscriptionFixture("grace", -3600, true, true, false, false)
        const grace = testDriver.controller.subscription
        compare(grace.entitlementState, "grace")
        compare(grace.paidExpired, true)
        verify(grace.graceUntil instanceof Date && grace.graceUntil > grace.asOf)
        verify(grace.deviceLimit === null || grace.deviceLimit === undefined)
        verify(findChild(homePage, "subscriptionPlanTraffic").text.includes("unlimited"))
        verify(findChild(homePage, "subscriptionRenewButton").visible)
        verify(findChild(homePage, "subscriptionRenewButton").enabled)
        compare(findChild(homePage, "subscriptionTrafficBar").visible, false)
        setSubscriptionFixture("suspended", -3600, true, false, false, true)
        compare(testDriver.controller.subscription.entitlementState, "suspended")
        compare(testDriver.controller.subscription.paidExpired, true)
        compare(testDriver.controller.subscription.deviceLimit, 4)
        verify(findChild(homePage, "subscriptionRenewButton").visible)
        verify(findChild(homePage, "subscriptionRenewButton").enabled)
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.activeCandidateId, candidate)
        compare(testDriver.controller.prototypeProtectionEnabled, true)
        setSubscriptionFixture("legacy", 172800, false, true, false, false)
        compare(testDriver.controller.subscription.signed, false)
        compare(testDriver.controller.subscription.fresh, false)
        compare(findChild(homePage, "subscriptionTitle").text, "<b>Legacy plan</b>")
        compare(findChild(homePage, "subscriptionTitle").textFormat, Text.PlainText)
        compare(testDriver.controller.subscription.entitlementState, "unknown")
        compare(testDriver.controller.subscription.renewAvailable, false)
        compare(findChild(homePage, "subscriptionRenewButton").visible, false)
        compare(testDriver.controller.renewSubscription(), false)
        verifyQuietMain()
        compare(testDriver.subscriptionOpenedUrlCount, 0)
        compare(testDriver.subscriptionDeliveryCount, 0)
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(testDriver.controller.canStart, true)
    }

    function test_subscriptionExpiryRollbackAndAudienceNeverAuthorizeRenewal() {
        setSubscriptionFixture("active", 3600, true, false, false, true)
        verify(findChild(homePage, "subscriptionRenewButton").visible)
        verify(findChild(homePage, "subscriptionRenewButton").enabled)
        testDriver.advanceSubscriptionClock(301)
        tryVerify(function() { return testDriver.controller.subscription.fresh === false })
        compare(testDriver.controller.subscription.renewAvailable, false)
        compare(findChild(homePage, "subscriptionRenewButton").visible, false)
        compare(testDriver.controller.renewSubscription(), false)
        compare(testDriver.controller.subscription.error, "expired")
        verify(findChild(homePage, "subscriptionCard").visible)
        compare(findChild(homePage, "subscriptionTitle").text, "<b>Signed plan</b>")
        testDriver.advanceSubscriptionClock(-301)
        compare(testDriver.controller.subscription.fresh, false)
        compare(findChild(homePage, "subscriptionRenewButton").visible, false)
        compare(testDriver.controller.renewSubscription(), false)
        compare(testDriver.subscriptionOpenedUrlCount, 0)
        setSubscriptionFixture("active", 172800, true, false, false, true,
            "33333333-3333-4333-8333-333333333333")
        tryVerify(function() { return testDriver.controller.subscription.available === false })
        compare(findChild(homePage, "subscriptionCard").visible, false)
        compare(findChild(homePage, "subscriptionRenewButton").visible, false)
        compare(testDriver.controller.renewSubscription(), false)
        compare(testDriver.subscriptionDeliveryCount, 0)
        compare(testDriver.controller.canStart, true)
    }

    function test_subscriptionReminderAvailabilityClaimAndClickOnlyFocus() {
        setSubscriptionFixture("active", 172800, true, false, false, true)
        compare(testDriver.subscriptionDeliveryCount, 0)
        compare(testDriver.subscriptionMessageCount, 0)
        subscriptionSink.supportsMessages = false
        subscriptionSink.available = true
        compare(testDriver.subscriptionDeliveryCount, 0)
        compare(subscriptionSink.messageCount, 0)
        subscriptionSink.supportsMessages = true
        tryCompare(testDriver, "subscriptionDeliveryCount", 1)
        compare(testDriver.subscriptionMessageCount, 1)
        compare(subscriptionSink.messageCount, 1)
        verify(subscriptionSink.lastTitle.length > 0)
        verify(subscriptionSink.lastBody.length > 0)
        compare(testDriver.subscriptionOpenedUrlCount, 0)
        setSubscriptionFixture("active", 172800, true, false, true, true)
        compare(testDriver.subscriptionDeliveryCount, 1)
        compare(subscriptionSink.messageCount, 1)
        subscriptionSink.subscriptionMessageClicked()
        compare(subscriptionSink.restoreCount, 1)
        compare(testDriver.subscriptionFocusCount, 1)
        compare(testDriver.subscriptionOpenedUrlCount, 0)
        compare(activationSpy.count, 0)
        verify(findChild(homePage, "subscriptionCard").activeFocus)
        // A fresh publication after 36 hours reaches T-1 for the same paid
        // expiry; missed/older stages are never replayed as a queue.
        subscriptionSink.available = false
        testDriver.advanceSubscriptionClock(129600)
        setSubscriptionFixture("active", 43200, true, false, false, true)
        compare(testDriver.controller.subscription.reminderStage, "T-1")
        subscriptionSink.available = true
        tryCompare(testDriver, "subscriptionDeliveryCount", 2)
        compare(subscriptionSink.messageCount, 2)
        setSubscriptionFixture("grace", -3600, true, false, false, true)
        compare(testDriver.controller.subscription.reminderStage, "T0")
        tryCompare(testDriver, "subscriptionDeliveryCount", 3)
        compare(subscriptionSink.messageCount, 3)
        compare(testDriver.subscriptionOpenedUrlCount, 0)
    }

    function test_subscriptionLedgerFailureAndRetryStayOutOfConnectionState() {
        setSubscriptionFixture("active", 172800, true, false, false, true)
        testDriver.setSubscriptionLedgerFailure(true)
        subscriptionSink.available = true
        tryVerify(function() { return testDriver.controller.subscription.notificationError !== "none" })
        compare(testDriver.subscriptionDeliveryCount, 0)
        compare(testDriver.controller.subscription.notificationError,
            testDriver.controller.subscriptionController.notificationError)
        compare(findChild(homePage, "subscriptionNotificationError"), null)
        verify(findChild(homePage, "subscriptionCard").visible)
        verifyQuietMain()
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        const beforeError = testDriver.subscriptionRefreshCount()
        testDriver.setSubscriptionError()
        tryVerify(function() { return testDriver.subscriptionRefreshCount() > beforeError }, 5000)
        tryCompare(testDriver.controller.subscriptionController, "busy", false)
        compare(testDriver.controller.subscription.error, "api_failure")
        compare(testDriver.controller.subscriptionController.error, "api_failure")
        compare(findChild(homePage, "subscriptionError"), null)
        verifyQuietMain()
        const beforeRetry = testDriver.subscriptionRefreshCount()
        // Retry remains an explicit checked controller operation; compact
        // Home deliberately has no metadata error or refresh controls.
        compare(findChild(homePage, "subscriptionRefreshButton"), null)
        testDriver.controller.refreshSubscription()
        tryVerify(function() { return testDriver.subscriptionRefreshCount() > beforeRetry }, 5000)
        tryCompare(testDriver.controller.subscriptionController, "busy", false)
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.prototypeProtectionEnabled, true)
        compare(testDriver.subscriptionOpenedUrlCount, 0)
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(testDriver.controller.canStart, true)
    }

    function test_noticesPlainTextExactRevisionDismissAndNewRevision() {
        const metadata = testDriver.controller.metadataController
        setMetadataFixture("revision-test", "9007199254740993", "UP")
        compare(typeof metadata.notices[0].revision, "string")
        compare(metadata.notices[0].revision, "9007199254740993")
        // Notices remain a checked controller resource; quiet Home no longer
        // renders their text or offers notice actions/dismissal controls.
        compare(metadata.notices[0].text, "<b>Scheduled maintenance</b>")
        verifyQuietMain()
        compare(findChild(homePage, "noticeText-revision-test"), null)
        compare(findChild(homePage, "noticeAction-revision-test"), null)
        compare(findChild(homePage, "noticeDismiss-revision-test"), null)
        verify(!visibleTextContains(homePage, "Scheduled maintenance"))
        verify(metadata.notices[0].actionAvailable)
        compare(metadata.openNoticeAction("revision-test", "9007199254740992"), false)
        compare(testDriver.openedUrlCount, 0)
        compare(metadata.openNoticeAction("revision-test", "9007199254740993"), true)
        compare(testDriver.openedUrlCount, 1)
        compare(testDriver.openedUrl, "https://support.synthetic.example/help")
        compare(metadata.dismissNotice("revision-test", "9007199254740992"), false)
        compare(metadata.notices.length, 1)
        compare(metadata.dismissNotice("revision-test", "9007199254740993"), true)
        tryVerify(function() { return metadata.notices.length === 0 })

        const beforeDismissedRefresh = testDriver.metadataRefreshCount()
        testDriver.setMetadataFixture("revision-test", "9007199254740993", "UP",
            "22222222-2222-4222-8222-222222222222", "ru")
        tryVerify(function() { return testDriver.metadataRefreshCount() > beforeDismissedRefresh }, 5000)
        tryCompare(metadata, "busy", false)
        compare(metadata.notices.length, 0)
        setMetadataFixture("revision-test", "9007199254740994", "UP")
        compare(metadata.notices[0].revision, "9007199254740994")
        compare(metadata.dismissalError, "none")
    }

    function test_serviceStatusDownAndStaleDoNotChangeOnlineOrGuard() {
        const metadata = testDriver.controller.metadataController
        setMetadataFixture("status-test", "1", "UP")
        verifyQuietMain()
        compare(metadata.services.length, 10)
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        compare(testDriver.controller.prototypeProtectionEnabled, true)
        const candidate = testDriver.controller.activeCandidateId
        setMetadataFixture("status-test", "2", "DOWN")
        verifyQuietMain()
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.activeCandidateId, candidate)
        compare(testDriver.controller.prototypeProtectionEnabled, true)
        setMetadataFixture("status-test", "3", "EXPIRED")
        verifyQuietMain()
        for (let index = 0; index < metadata.services.length; ++index) compare(metadata.services[index].state, "UNKNOWN")
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.prototypeProtectionEnabled, true)
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(testDriver.controller.canStart, true)
    }

    function test_metadataErrorsRetryAndReportRequireExplicitAction() {
        const metadata = testDriver.controller.metadataController
        setMetadataFixture("error-test", "1", "UP")
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        const beforeErrorsRefresh = testDriver.metadataRefreshCount()
        testDriver.setMetadataErrors()
        tryVerify(function() { return testDriver.metadataRefreshCount() > beforeErrorsRefresh }, 5000)
        tryCompare(metadata, "busy", false)
        verify(metadata.noticesError !== "none")
        verify(metadata.statusError !== "none")
        compare(testDriver.reportRequestCount, 0)
        compare(metadataReportDialog.visible, false)
        compare(testDriver.openedUrlCount, 0)
        verifyQuietMain()
        findChild(aboutPage, "aboutReportProblemButton").clicked()
        compare(testDriver.reportRequestCount, 1)
        compare(testDriver.lastReportResource, "status")
        tryCompare(metadataReportDialog, "visible", true)
        const explanation = findChild(metadataReportDialog, "diagnosticsReportExplanation")
        compare(explanation.textFormat, Text.PlainText)
        verify(explanation.text.includes("without keys, addresses or full logs"))
        compare(testDriver.diagnosticsPostCount(), 0)
        verify(explanation.text.includes("Opening this window collects and sends nothing"))
        compare(testDriver.openedUrlCount, 0)
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.prototypeProtectionEnabled, true)
        testDriver.controller.requestMetadataReport("arbitrary-resource")
        compare(testDriver.reportRequestCount, 1)
        metadataReportDialog.close()
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(testDriver.controller.canStart, true)
    }

    function test_localeAccountNamespacesAndActionRechecksFreshPolicy() {
        const metadata = testDriver.controller.metadataController
        setMetadataFixture("account-test", "1", "UP")
        verifyQuietMain()
        compare(findChild(homePage, "noticeDismiss-account-test"), null)
        compare(metadata.dismissNotice("account-test", "1"), true)
        compare(metadata.notices.length, 0)
        setMetadataFixture("account-test", "1", "UP", "33333333-3333-4333-8333-333333333333")
        compare(metadata.notices.length, 1)

        metadata.locale = "en"
        tryCompare(metadata, "busy", false)
        compare(metadata.locale, "en")
        tryVerify(function() { return testDriver.requestedMetadataLocale() === "en" })
        compare(metadata.notices.length, 0)
        setMetadataFixture("locale-test", "1", "UP", "33333333-3333-4333-8333-333333333333", "en")
        metadata.locale = "invalid"
        compare(metadata.locale, "en")
        compare(metadata.notices[0].id, "locale-test")
        verify(metadata.notices[0].actionAvailable)
        testDriver.setPolicy(false, false, 0)
        tryCompare(testDriver.controller, "clientPolicyBusy", false)
        tryVerify(function() { return metadata.notices.length === 1 && !metadata.notices[0].actionAvailable })
        compare(metadata.openNoticeAction("locale-test", "1"), false)
        compare(testDriver.openedUrlCount, 0)
    }

    function test_offlineProtectedRetriesAutomaticallyAndStopCancels() {
        testDriver.prepareOfflineThenRetry()
        const connectionButton = findChild(homePage, "connectionButton")
        const stopButton = findChild(homePage, "stopProtectionButton")

        connectionButton.clicked()

        tryCompare(
            testDriver.controller,
            "connectionState",
            "OfflineProtected")
        compare(homePage.offlineProtected, true)
        compare(homePage.reconnecting, true)
        compare(testDriver.controller.prototypeProtectionEnabled, true)

        tryCompare(testDriver.controller, "connectionState", "Online", 15000)
        verify(testDriver.controller.activeCandidateId.length > 0)

        testDriver.prepareOfflineThenRetry()
        connectionButton.clicked()
        tryCompare(
            testDriver.controller,
            "connectionState",
            "OfflineProtected")
        tryCompare(stopButton, "visible", true)

        stopButton.clicked()

        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        compare(testDriver.controller.prototypeProtectionEnabled, false)
    }
    function openDiagnostics() {
        const d = testDriver.controller.diagnosticsController
        tryCompare(d, "canPreparePreview", true, 5000)
        findChild(aboutPage, "aboutReportProblemButton").clicked()
        tryCompare(metadataReportDialog, "visible", true)
        return d
    }

    function test_diagnosticsOpenAndExactConsentPreview() {
        const d = openDiagnostics()
        compare(testDriver.diagnosticsCheckCount(), 0)
        compare(testDriver.diagnosticsPostCount(), 0)
        compare(d.consent, false)
        findChild(metadataReportDialog, "diagnosticsPrepareButton").clicked()
        tryCompare(d, "state", "preview")
        const bytes = d.preview
        const packet = JSON.parse(bytes)
        compare(packet.consent, true)
        compare(packet.checks.length, 0)
        verify(!packet.hasOwnProperty("counters"))
        compare(d.consent, false)
        compare(d.canSend, false)
        compare(findChild(metadataReportDialog, "diagnosticsPreviewText").text, bytes)
        d.consent = true
        verify(d.canSend)
        verify(d.send())
        verify(!d.send())
        tryCompare(d, "state", "ticket")
        compare(testDriver.diagnosticsPostCount(), 1)
        compare(testDriver.diagnosticsSubmittedBody(), bytes)
        compare(testDriver.diagnosticsCopyCount, 0)
        findChild(metadataReportDialog, "diagnosticsCopyTicketButton").clicked()
        compare(testDriver.diagnosticsCopyCount, 1)
        compare(testDriver.copiedDiagnosticsTicket, d.ticket)
        compare(testDriver.controller.connectionState, "Disconnected")
    }

    function test_diagnosticsCheckReadOnlyKeepsOnlineAndGuard() {
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        const d = openDiagnostics()
        findChild(metadataReportDialog, "diagnosticsCheckButton").clicked()
        tryCompare(d, "state", "results", 5000)
        compare(testDriver.diagnosticsCheckCount(), 1)
        compare(testDriver.diagnosticsPostCount(), 0)
        compare(d.stages.length, 4)
        const codes = ["dns", "entry", "exit", "connectivity"]
        for (let i = 0; i < codes.length; ++i) {
            compare(d.stages[i].stage, codes[i])
            compare(d.stages[i].result, "ok")
        }
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.prototypeProtectionEnabled, true)
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
    }

    function test_diagnosticsConsentResetAndPendingSameRequestRetry() {
        const d = openDiagnostics()
        d.preparePreview()
        tryCompare(d, "state", "preview")
        const original = d.preview
        d.consent = true
        d.includeCounters = true
        compare(d.consent, false)
        compare(d.canSend, false)
        d.preparePreview()
        tryVerify(function() { return d.preview.length > 0 && d.preview !== original && d.previewAvailable && !d.busy })
        testDriver.setDiagnosticsTestMode("expired_receipt")
        d.consent = true
        const submitted = d.preview
        verify(d.send())
        tryCompare(d, "state", "receipt_unconfirmed")
        compare(d.pending, true)
        compare(d.ticket, "")
        compare(d.canCopyTicket, false)
        compare(d.consent, false)
        testDriver.setDiagnosticsTestMode("normal")
        d.consent = true
        verify(d.retry())
        tryCompare(d, "state", "ticket")
        compare(testDriver.diagnosticsPostCount(), 2)
        verify(testDriver.diagnosticsRetryUsedSameRequest())
        compare(testDriver.diagnosticsSubmittedBody(), submitted)
    }

    function test_diagnosticsCancelInFlightPreservesPendingWithoutVpnMutation() {
        const d = openDiagnostics()
        d.preparePreview()
        tryCompare(d, "state", "preview")
        testDriver.setDiagnosticsTestMode("hold_send")
        d.consent = true
        verify(d.send())
        tryVerify(function() { return testDriver.diagnosticsPostCount() === 1 })
        d.cancel()
        tryCompare(d, "state", "receipt_unconfirmed", 5000)
        compare(d.pending, true)
        compare(d.ticket, "")
        compare(d.canCopyTicket, false)
        compare(testDriver.diagnosticsPostCount(), 1)
        compare(testDriver.controller.connectionState, "Disconnected")
        verify(!d.discardPending(false))
        testDriver.setDiagnosticsTestMode("normal")
        verify(d.discardPending(true))
        tryCompare(d, "pending", false)
        compare(testDriver.diagnosticsPostCount(), 1)
    }

    function test_diagnosticsNarrowDialogPrivacyAndClipboardFailure() {
        resizeTestViewport(400, defaultTestHeight)
        const d = openDiagnostics()
        verify(metadataReportDialog.width <= 400)
        const explanation = findChild(metadataReportDialog, "diagnosticsReportExplanation")
        compare(explanation.textFormat, Text.PlainText)
        d.preparePreview()
        tryCompare(d, "state", "preview")
        verify(!d.preview.includes("22222222-2222"))
        verify(!d.preview.includes("10.8.0."))
        verify(!d.preview.includes("synthetic-proof"))
        d.consent = true
        metadataReportDialog.close()
        compare(d.consent, false)
        compare(testDriver.diagnosticsPostCount(), 0)
        testDriver.controller.openConnectionDiagnostics()
        d.consent = true
        verify(d.send())
        tryCompare(d, "state", "ticket")
        testDriver.setDiagnosticsClipboardFailure(true)
        verify(!d.copyTicket())
        compare(testDriver.diagnosticsCopyCount, 0)
        compare(d.error, "clipboard_unavailable")
        resizeTestViewport(defaultTestWidth, defaultTestHeight)
    }

    function test_diagnosticsPolicyExpiryCancelsReceiptAuthority() {
        testDriver.setPolicy(false, false, 1200)
        tryCompare(testDriver.controller, "clientPolicyBusy", false)
        compare(testDriver.controller.clientPolicyFresh, true)
        const eventsBefore = testDriver.agentEventCount()
        const d = openDiagnostics()
        d.preparePreview()
        tryCompare(d, "state", "preview")
        testDriver.setDiagnosticsTestMode("hold_send")
        d.consent = true
        verify(d.send())
        tryVerify(function() { return testDriver.diagnosticsPostCount() === 1 })
        // Expiry revokes this receipt authority without revoking the cached
        // VPN profile. The held POST must stop before its transport is released.
        tryCompare(testDriver.controller, "clientPolicyFresh", false, 4000)
        compare(testDriver.controller.clientPolicyRestricted, false)
        tryCompare(d, "sending", false)
        compare(d.busy, false)
        compare(d.consent, false)
        compare(d.ticket, "")
        compare(d.canCopyTicket, false)
        verify(!d.copyTicket())
        compare(testDriver.diagnosticsCopyCount, 0)
        compare(testDriver.controller.connectionState, "Disconnected")
        compare(testDriver.controller.canStart, true)
        compare(testDriver.agentEventCount(), eventsBefore)
        testDriver.setDiagnosticsTestMode("normal")
        tryCompare(testDriver.controller, "clientPolicyBusy", false)
        testDriver.setPolicy(false, false, 3600000)
        tryCompare(testDriver.controller, "clientPolicyFresh", true, 5000)
        compare(testDriver.controller.clientPolicyRestricted, false)
        tryCompare(d, "pending", true, 5000)
        compare(d.ticket, "")
        compare(d.canCopyTicket, false)
        compare(d.consent, false)
        compare(testDriver.diagnosticsPostCount(), 1)
        compare(testDriver.agentEventCount(), eventsBefore)
    }

}
