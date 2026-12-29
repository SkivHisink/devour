pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

ApplicationWindow {
    id: window

    required property var applicationController
    // AppPreferences on desktop; null where the platform has none.
    property var preferences: null
    property var splitTunnel: null
    // Device routing rules + traffic journal (desktop for now).
    property var routingRules: null
    // OpenVpnComponentReport on desktop: why the OpenVPN component install
    // failed and which OpenVPN is on the machine; null elsewhere.
    property var openVpnComponent: null
    property var mods: null
    // iOS: whether the data notice was accepted on this device. Null where
    // the notice is not shown.
    property var privacyNotice: null
    property bool suppressAutoConnect: false
    property bool restoreLinuxDesktopInTray: false
    readonly property int homeTabIndex: 0
    readonly property int serversTabIndex: 1
    readonly property int settingsTabIndex: 2
    readonly property int keysTabIndex: 3

    readonly property bool mobilePlatform:
        Qt.platform.os === "android" || Qt.platform.os === "ios"
    readonly property bool customChrome: Qt.platform.os === "windows"

    // The custom frame is a Windows-specific presentation choice. macOS and
    // Linux keep their native window controls, while Android and iOS own the
    // application window lifecycle entirely. Applying desktop frameless flags
    // to those targets removes platform navigation and safe-area behavior.
    flags: customChrome
        ? Qt.Window | Qt.FramelessWindowHint
        : Qt.Window

    // One fixed size on desktop: every page is laid out (and checked for
    // text that must fit) at exactly this width, and the window stretches in
    // neither direction. Only a screen too short for it gets a shorter one.
    readonly property int desktopWidth: 440
    // Tall enough for the home page in its usual states without scrolling;
    // a rarer, taller state scales its centre block down slightly instead.
    // The current monitor's work-area height, published from C++ (main.cpp
    // followScreenWorkArea). QML's Screen.desktopAvailableHeight spans the
    // whole virtual desktop, so it is only the fallback (e.g. test harnesses).
    property int screenAvailableHeight: 0
    readonly property int desktopHeight: Math.min(800,
        screenAvailableHeight > 0 ? screenAvailableHeight - 16
        : Math.min(Screen.desktopAvailableHeight > 0 ? Screen.desktopAvailableHeight - 16 : 800,
                   Screen.height > 0 ? Screen.height - 64 : 800))
    width: desktopWidth
    height: desktopHeight
    minimumWidth: mobilePlatform ? 0 : desktopWidth
    maximumWidth: mobilePlatform ? 16777215 : desktopWidth
    minimumHeight: mobilePlatform ? 0 : desktopHeight
    maximumHeight: mobilePlatform ? 16777215 : desktopHeight
    // Started at sign-in with "Start minimized": only the tray icon appears.
    // Decided once at launch: Component.onCompleted freezes it (see there).
    visible: !restoreLinuxDesktopInTray && !(preferences !== null && preferences.startedAtSignIn
               && preferences.startInTray)
    title: qsTr("Devour")
    color: Theme.background

    // Shown again from the tray or the taskbar, the window could keep the
    // scale it had while hidden (e.g. after a remote-desktop reconnect changed
    // it): only part of it was painted until the user dragged it. A one-pixel
    // move and back makes the platform re-evaluate screen and scale exactly as
    // that drag did.
    // Screen changes raised by the nudge itself (a one-pixel move across a
    // monitor boundary) must not schedule another nudge.
    property bool placementNudging: false
    function nudgePlacement() {
        window.placementNudging = true
        const x = window.x
        window.x = x + 1
        window.x = x
        window.placementNudging = false
        window.requestUpdate()
    }
    function settlePlacement() {
        if (!window.customChrome) {
            return
        }
        // A named callback: repeated requests in one turn collapse into one.
        Qt.callLater(window.nudgePlacement)
    }

    onVisibilityChanged: function(visibility) {
        if (visibility === Window.Windowed) {
            window.settlePlacement()
            window.sizeFixAttempts = 0
            Qt.callLater(window.enforceDesktopSize)
        }
    }
    Binding { target: window.applicationController; property: "windowVisible"; value: window.visible && window.visibility !== Window.Minimized }

    // Moving to a monitor with another scale factor (a 4K screen at 150%
    // beside 1080p screens at 100%) kept this fixed-size frameless window's
    // physical size: on the 100% screen it came out 1.5x too large and taller
    // than the screen. Re-assert the fixed logical size whenever it drifts,
    // at most a few times per screen so a refusing platform cannot loop us.
    property int sizeFixAttempts: 0
    function enforceDesktopSize() {
        // A hidden or minimized window is settled when it is shown again.
        if (window.mobilePlatform || !window.visible
                || window.visibility === Window.Minimized) {
            return
        }
        const w = window.desktopWidth
        const h = window.desktopHeight
        if (window.width === w && window.height === h
                && window.minimumWidth === w && window.maximumWidth === w
                && window.minimumHeight === h && window.maximumHeight === h) {
            window.sizeFixAttempts = 0
            return
        }
        if (window.sizeFixAttempts >= 3) {
            return
        }
        window.sizeFixAttempts += 1
        // Lift the old limits first: they may still be held in the previous
        // screen's pixels and would refuse the new size.
        window.minimumWidth = 0
        window.minimumHeight = 0
        window.maximumWidth = 16777215
        window.maximumHeight = 16777215
        window.width = w
        window.height = h
        window.minimumWidth = w
        window.maximumWidth = w
        window.minimumHeight = h
        window.maximumHeight = h
        // Verify on the next turn: a match resets the budget, and a later
        // platform resize gets the remaining attempts.
        Qt.callLater(window.enforceDesktopSize)
    }
    onScreenChanged: {
        window.sizeFixAttempts = 0
        if (!window.placementNudging) {
            window.settlePlacement()
        }
        Qt.callLater(window.enforceDesktopSize)
    }
    onDesktopHeightChanged: {
        window.sizeFixAttempts = 0
        Qt.callLater(window.enforceDesktopSize)
    }
    onWidthChanged: {
        if (!window.mobilePlatform && window.width !== window.desktopWidth) {
            Qt.callLater(window.enforceDesktopSize)
        }
    }
    onHeightChanged: {
        if (!window.mobilePlatform && window.height !== window.desktopHeight) {
            Qt.callLater(window.enforceDesktopSize)
        }
    }

    // "Connect on start": once, as soon as a usable profile is ready.
    property bool autoConnectSettled: false

    // The lifecycle worker may publish Ready while this window is loading.
    // Check its current state as well as observing subsequent changes.
    Component.onCompleted: {
        // Replace the launch binding with its value. Left live, it re-ran on
        // every saved preference (they share one notify signal) and hid a
        // window the user had opened from the tray, e.g. when the protocol
        // pin was saved.
        window.visible = window.visible
        if (window.restoreLinuxDesktopInTray) {
            Qt.callLater(() => {
                // The tray loader finishes as the shell is constructed.
                // Keep the restored session reachable when it has no icon.
                if (!window.trayResident && !window.quitting)
                    window.show()
            })
        }
        window.tryAutoConnect()
    }

    // The tunnel protocol pinned for the last connection that came up. It is
    // restored once the signed catalog says it is still offered; a protocol
    // that failed or crashed was never saved, so it is not restored.
    property bool protocolRestoreSettled: false
    // Auto-connect stops waiting for a late catalog; the restore still runs
    // when the catalog arrives.
    property bool protocolRestoreTimedOut: false
    // Setting the pin rebuilds availableProtocolOptions synchronously, which
    // re-enters restore/auto-connect through the change handler below.
    property bool protocolRestoreInProgress: false

    function restoreSavedProtocol() {
        if (window.protocolRestoreSettled || window.protocolRestoreInProgress) {
            return
        }
        const saved = window.preferences !== null && typeof window.preferences.tunnelProtocol === "string"
            ? window.preferences.tunnelProtocol : ""
        if (saved.length === 0 || routeState.ownServersOnly) {
            window.protocolRestoreSettled = true
            return
        }
        if (routeState.catalogEnforced && !routeState.catalogReady) {
            return
        }
        window.protocolRestoreInProgress = true
        const offered = routeState.availableProtocolOptions.some(option => option.catalogCode === saved)
        if (offered) {
            routeState.protocolPinned = true
            // The pin may have rebuilt the options: look the index up again.
            const options = routeState.availableProtocolOptions
            for (let index = 0; index < options.length; ++index) {
                if (options[index].catalogCode === saved) {
                    routeState.protocolIndex = index
                    break
                }
            }
            routeState.acceptCurrentProtocolChoice()
        }
        window.protocolRestoreInProgress = false
        window.protocolRestoreSettled = true
        // Start only after the model-change handlers have returned.
        Qt.callLater(window.tryAutoConnect)
        window.restoredProtocolPending = offered
        if (offered) Qt.callLater(window.applyRestoredProtocol)
    }

    // The restored pin still has to reach a tunnel that was adopted from the
    // service, possibly later than the catalog.
    property bool restoredProtocolPending: false

    // A tunnel adopted from the service, or started before the catalog
    // arrived, may run another protocol. The pin means "always this one",
    // so move the live tunnel onto it. A tunnel that already runs it stays;
    // only failover has to learn about the pin. Android's service fixed its
    // own plan at start.
    function applyRestoredProtocol() {
        const controller = window.applicationController
        const active = controller.activePublicProtocol
        if (!window.restoredProtocolPending || !controller.online || !active) return
        window.restoredProtocolPending = false
        const pinned = routeState.selectedProtocolCatalogCode
        if (!routeState.protocolPinned || pinned.length === 0) return
        if (active !== pinned || (!window.mobilePlatform && controller.poolSourceActive !== true
                && controller.managedProtocolPin !== pinned)) {
            // A service call can be running at this moment. The connection
            // reports its end, and the pin is applied then.
            window.restoredProtocolPending = !routeState.protocolChoiceChanged()
                && controller.routePreferenceError === "connection_locked"
        }
    }

    function rememberProtocol() {
        const controller = window.applicationController
        // Until the saved pin has been restored, an unpinned route only means
        // the catalog is not ready yet: never erase the saved choice then.
        if (window.preferences === null || typeof window.preferences.tunnelProtocol !== "string"
                || routeState.ownServersOnly || !controller.online
                || !window.protocolRestoreSettled) {
            return
        }
        if (!routeState.protocolPinned) {
            window.preferences.tunnelProtocol = ""
            return
        }
        // Only the protocol the live tunnel really uses: during a switch the
        // old tunnel is still online while the new pin is not yet proven.
        const pinned = routeState.selectedProtocolCatalogCode
        if (pinned.length > 0 && controller.activePublicProtocol === pinned) {
            window.preferences.tunnelProtocol = pinned
        }
    }

    // Never wait for a catalog that does not arrive: start without the pin.
    // The pin is applied when the catalog does arrive.
    Timer {
        interval: 15000
        running: !window.protocolRestoreSettled && !window.protocolRestoreTimedOut
        onTriggered: {
            window.protocolRestoreTimedOut = true
            window.tryAutoConnect()
        }
    }

    Connections {
        target: routeState

        function onAvailableProtocolOptionsChanged() {
            window.restoreSavedProtocol()
            // Never start a connection from inside a model rebuild.
            Qt.callLater(window.tryAutoConnect)
        }
    }

    function tryAutoConnect(deferStart) {
        const controller = window.applicationController
        // An owner Stop can be discovered before profile or protocol restore.
        if (controller.stopping === true || controller.connectionState === "StoppedWithCleanupPending") {
            window.autoConnectSettled = true
            return
        }
        if (deferStart === true) {
            // Discovery can publish recovery changes before settling the service session.
            Qt.callLater(window.tryAutoConnect)
            return
        }
        if (window.protocolRestoreInProgress) {
            return
        }
        window.restoreSavedProtocol()
        if (window.autoConnectSettled || window.preferences === null
                || window.suppressAutoConnect || controller.startupConnectBlocked
                || !window.preferences.connectOnStart
                || !(window.protocolRestoreSettled || window.protocolRestoreTimedOut)) {
            return
        }
        // A service-owned session can be preparing before it can report Online.
        if (controller.online || controller.busy || controller.canDisconnect) {
            window.autoConnectSettled = true
            return
        }
        if (!controller.clientProfileReady || controller.clientLifecycleBusy
                || !controller.canStart) {
            return
        }
        window.autoConnectSettled = true
        if (routeState.applyManagedProtocolPin()) {
            controller.startOnApplicationStartup()
        }
    }

    Connections {
        target: window.applicationController

        function onClientLifecycleChanged() {
            window.tryAutoConnect(true)
        }

        function onConnectionChanged() {
            window.rememberProtocol()
            window.tryAutoConnect(true)
            if (window.restoredProtocolPending) Qt.callLater(window.applyRestoredProtocol)
        }

        function onDiagnosticReportRequested(resource) {
            metadataReportDialog.resource = resource
            metadataReportDialog.open()
        }

        function onFocusSubscriptionRequested() {
            window.showTab(window.homeTabIndex)
            if (homeStack.depth > 1) homeStack.pop(null, StackView.Immediate)
            if (homeStack.currentItem) homeStack.currentItem.focusSubscriptionCard()
        }
    }

    DiagnosticsReportDialog {
        id: metadataReportDialog
        controller: window.applicationController.diagnosticsController
    }

    function showTab(index) {
        tabBar.currentIndex = index
    }

    Connections {
        target: window.mods
        function onOpenCatalogRequested() {
            window.showTab(window.serversTabIndex)
            if (serversStack.depth > 1)
                serversStack.pop(null, StackView.Immediate)
            window.show()
            window.raise()
        }
    }

    // Set only by an explicit Quit (tray menu or Settings), so the close below
    // goes through.
    property bool quitting: false
    readonly property bool trayResident:
        trayLoader.item !== null && trayLoader.item.available

    // The one way out of the program; closing the window is not it while a
    // tray icon keeps the app reachable.
    function quitApplication() {
        if (Qt.platform.os === "android") {
            window.applicationController.backgroundApplication()
            return
        }
        window.quitting = true
        Qt.quit()
    }

    // Closing the window hides it to the notification area while there is
    // one to return from; without a tray the close ends the program as usual.
    onClosing: function(close) {
        // The system back action on Android and iOS arrives as a close; with
        // a page open it means "back", as it did for the former pop-ups.
        if (window.mobilePlatform && !window.quitting) {
            const stack = shell.stackAt(tabBar.currentIndex)
            if (stack.depth > 1) {
                close.accepted = false
                stack.pop()
                return
            }
            if (Qt.platform.os === "android") {
                close.accepted = false
                window.applicationController.backgroundApplication()
                return
            }
        }
        if (window.trayResident && !window.quitting) {
            close.accepted = false
            window.hide()
            trayLoader.item.announceHidden()
        }
    }

    Loader {
        id: trayLoader

        active: !window.mobilePlatform
        sourceComponent: TrayIcon {
            window: window
            applicationController: window.applicationController
            onQuitRequested: window.quitApplication()
            onProtectionSettingsRequested: {
                window.showTab(window.settingsTabIndex)
                if (settingsStack.depth > 1) settingsStack.pop(null, StackView.Immediate)
                const settings = settingsStack.push(applicationSettingsPageComponent, {}, StackView.Immediate)
                if (settings) Qt.callLater(settings.showProtectionSection)
            }
        }
    }

    SubscriptionNotificationAdapter {
        applicationController: window.applicationController
        sink: trayLoader.item
    }

    // Route choices, held once for the whole window so the Home route card,
    // the Servers page and the Connection page all show and change the same
    // state, whichever tab they were opened from.
    RouteSettings {
        id: routeState

        applicationController: window.applicationController
        connectionLocked: window.applicationController.canDisconnect
        catalogEnforced:
            window.applicationController.clientLifecycleConfigured
        catalogBusy: window.applicationController.clientCatalogBusy
        catalogReady: window.applicationController.clientCatalogReady
        catalogProtocols:
            window.applicationController.clientCatalogProtocols
    }

    // First page of each tab.
    Component {
        id: homePageComponent

        HomePage {
            applicationController: window.applicationController
            routeSettings: routeState
            onActivationRequested: window.showTab(window.keysTabIndex)
            onLocationsRequested: homeStack.push(locationsPageComponent)
        }
    }

    Component {
        id: settingsPageComponent

        SettingsPage {
            applicationController: window.applicationController
            routeSettings: routeState
            quitAvailable: !window.mobilePlatform
            splitTunnel: window.splitTunnel
            onApplicationRequested:
                settingsStack.push(applicationSettingsPageComponent)
            onSplitTunnelRequested: settingsStack.push(splitTunnelPageComponent)
            routingRules: window.routingRules
            modsAvailable: window.mods !== null
            onRoutingRulesRequested: settingsStack.push(routingRulesPageComponent)
            onModsRequested: settingsStack.push(modsPageComponent)
            onConnectionRequested: settingsStack.push(connectionPageComponent)
            onLocalNetworksRequested: settingsStack.push(localNetworkPageComponent)
            onActivationRequested: window.showTab(window.keysTabIndex)
            onAboutRequested: settingsStack.push(aboutPageComponent)
            onQuitRequested: window.quitApplication()
        }
    }

    Component {
        id: keysPageComponent

        ActivationPage {
            applicationController: window.applicationController
            rootPage: true
            onActivated: window.showTab(window.homeTabIndex)
            onSavedKeysRequested: keysStack.push(serversPageComponent, { "showPool": true })
        }
    }

    // Pages pushed on top of a tab's first page. Each is created on push and
    // destroyed on pop; persistent state lives in routeState and the
    // controller, never in a page.
    Component {
        id: locationsPageComponent

        LocationsPage {
            routeSettings: routeState
            onBackRequested: StackView.view.pop()
            onServersRequested: StackView.view.push(serversPageComponent)
            onConnectionSettingsRequested:
                StackView.view.push(connectionPageComponent)
        }
    }

    Component {
        id: splitTunnelPageComponent

        SplitTunnelingPage {
            applicationController: window.applicationController
            splitTunnel: window.splitTunnel
            onBackRequested: StackView.view.pop()
        }
    }

    Component {
        id: routingRulesPageComponent

        RoutingRulesPage {
            applicationController: window.applicationController
            routingRules: window.routingRules
            onBackRequested: StackView.view.pop()
            onJournalRequested: StackView.view.push(trafficJournalPageComponent)
        }
    }

    Component {
        id: trafficJournalPageComponent

        TrafficJournalPage {
            applicationController: window.applicationController
            routingRules: window.routingRules
            onBackRequested: StackView.view.pop()
        }
    }

    Component {
        id: applicationSettingsPageComponent

        ApplicationSettingsPage {
            applicationController: window.applicationController
            preferences: window.preferences
            splitDrafts: window.splitTunnel
            routingRules: window.routingRules
            onBackRequested: StackView.view.pop()
        }
    }

    Component {
        id: modsPageComponent
        ModsPage {
            mods: window.mods
            onBackRequested: StackView.view.pop()
            onPanelRequested: (repository, modName) => StackView.view.push(
                modPanelPageComponent, { "repository": repository, "modName": modName })
        }
    }

    Component {
        id: modPanelPageComponent

        ModPanelPage {
            mods: window.mods
            onBackRequested: StackView.view.pop()
        }
    }

    Component {
        id: serverDirectoryComponent
        ServerDirectoryPage {
            routeSettings: routeState
            onEntriesRequested: serversStack.push(serversPageComponent, { "showPool": false })
            onExitsRequested: serversStack.push(locationsPageComponent)
        }
    }

    Component {
        id: serversPageComponent

        ServersPage {
            routeSettings: routeState
            onBackRequested: StackView.view.pop()
        }
    }

    Component {
        id: connectionPageComponent

        ConnectionPage {
            onServersRequested: StackView.view.push(serversPageComponent)
            routeSettings: routeState
            openVpnComponent: window.openVpnComponent
            onBackRequested: StackView.view.pop()
        }
    }

    Component {
        id: localNetworkPageComponent

        LocalNetworkPage {
            controller: window.applicationController.localNetworkController
            entryServers: routeState.entryServers
            activeEntryCode: window.applicationController.activeEntryCode
            onBackRequested: StackView.view.pop()
        }
    }

    Component {
        id: aboutPageComponent

        AboutPage {
            applicationController: window.applicationController
            onBackRequested: StackView.view.pop()
            onPrivacyRequested: StackView.view.push(privacyPageComponent)
        }
    }

    Component {
        id: privacyPageComponent

        PrivacyPage {
            onBackRequested: StackView.view.pop()
        }
    }

    WindowChrome {
        id: chrome

        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        window: window
        visible: window.customChrome
        z: 1
    }

    // Three tabs, each its own page stack, with the tab bar always under them.
    // Switching tabs keeps each stack where it was; pressing the current tab
    // again returns it to its first page.
    Item {
        id: shell

        enabled: !privacyNoticeLoader.active
        anchors.top: window.customChrome ? chrome.bottom : parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom

        function stackAt(index) {
            return [homeStack, serversStack, settingsStack, keysStack][index]
        }

        StackLayout {
            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: tabBar.top
            currentIndex: tabBar.currentIndex

            StackView {
                id: homeStack

                objectName: "homeStack"
                clip: true
                initialItem: homePageComponent
            }

            StackView {
                id: serversStack

                objectName: "serversStack"
                clip: true
                initialItem: serverDirectoryComponent
            }

            StackView {
                id: settingsStack

                objectName: "settingsStack"
                clip: true
                initialItem: settingsPageComponent
            }

            StackView {
                id: keysStack

                objectName: "keysStack"
                clip: true
                initialItem: keysPageComponent
            }
        }

        BottomTabBar {
            id: tabBar

            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom

            onTabClicked: function(index) {
                if (index === tabBar.currentIndex) {
                    const stack = shell.stackAt(index)
                    if (stack.depth > 1) {
                        stack.pop(null)
                    }
                } else {
                    tabBar.currentIndex = index
                }
            }
        }
    }

    Loader {
        id: privacyNoticeLoader

        anchors.fill: shell
        active: window.privacyNotice !== null && window.privacyNotice.accepted !== true
        sourceComponent: PrivacyNotice {
            objectName: "privacyNotice"
            onAccepted: window.privacyNotice.accepted = true
        }
    }

    // No resize grips: the desktop window has one fixed size (see above).
}
