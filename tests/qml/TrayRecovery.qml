import QtQuick
import QtTest
import Devour

TestCase {
    id: testCase
    name: "TrayRecovery"
    when: windowShown
    width: 440
    height: 800
    visible: true

    readonly property string runningText: "Checking protection and restoring internet access."
    readonly property string deniedText: "Recovery was not started because administrator confirmation was not granted."
    readonly property string restoredText: "Internet access has been restored."

    QtObject {
        id: inertUpdate
        readonly property string version: ""
        readonly property string notes: ""
        readonly property string signatureExplanation: ""
        readonly property string errorMessage: ""
        readonly property string consentToken: ""
        readonly property bool busy: false
        readonly property bool downloadAllowed: false
        readonly property bool retryAllowed: false
        readonly property bool installAllowed: false
        readonly property real progress: 0
        signal changed()
    }

    QtObject {
        id: protection
        property bool available: true
        property bool busy: false
        property bool safeMode: false
        property string phase: "idle_open"
        property string mode: "normal"
        property bool protectedObserved: false
        property bool modeChangeAllowed: true
        property bool disableBlockingAllowed: true
        property bool strictModeAllowed: true
        property bool releaseAllowed: true
        property bool resumeAllowed: false
        property bool reattachAllowed: false
        property string consentRevision: "initial"
        property string errorMessage: ""
        readonly property bool recoveryRequired: safeMode || phase === "recovery_protected"
            || (phase === "disconnected_protected" && protectedObserved)
        signal changed()
    }

    QtObject {
        id: controller
        property var protectionController: protection
        property bool online: false
        property bool busy: false
        property bool canDisconnect: false
        property string connectionState: "Disconnected"
        property string clientLifecycleState: "ready"
        property bool clientProfileReady: true
        property string diagnosticsState: "not_enabled"
        property var devicesController: null
        property var updateController: inertUpdate
        property var updateDiscoveryController: null
        property string protectionRecoveryMessage: ""
        property bool protectionRecoveryBusy: false
        property bool denyRecovery: false
        property int releases: 0
        property int recoveries: 0
        property int recoveryPageRequests: 0
        signal presentationChanged()

        function releaseOwnedProtection() {
            ++releases
            return true
        }
        function recoverOwnedProtection() {
            ++recoveries
            protectionRecoveryBusy = !denyRecovery
            protectionRecoveryMessage = denyRecovery ? testCase.deniedText : testCase.runningText
            presentationChanged()
            return !denyRecovery
        }
    }

    Component {
        id: trayComponent
        TrayIcon {
            window: testCase.Window.window
            applicationController: controller
        }
    }

    Component {
        id: settingsComponent
        ApplicationSettingsPage {
            width: testCase.width
            height: testCase.height
            applicationController: controller
        }
    }

    function init() {
        protection.available = true
        protection.phase = "idle_open"
        protection.protectedObserved = false
        controller.online = false
        controller.canDisconnect = false
        controller.connectionState = "Disconnected"
        controller.protectionRecoveryMessage = ""
        controller.protectionRecoveryBusy = false
        controller.denyRecovery = false
        controller.releases = 0
        controller.recoveries = 0
        controller.recoveryPageRequests = 0
    }

    function recoveryMenuItem(tray) {
        for (const item of tray.menu.items) {
            if (item.text === "Lift blocking" || item.text === "Connection protection") return item
        }
        fail("The tray must offer a route to recovery when the VPN blocks internet")
        return null
    }

    function test_trayOnlyOffersRecoveryForActualBlocking() {
        const tray = createTemporaryObject(trayComponent, testCase)
        verify(tray !== null)
        const recovery = recoveryMenuItem(tray)
        controller.online = true
        controller.canDisconnect = true
        controller.connectionState = "Connected"
        protection.phase = "online_protected"
        protection.protectedObserved = true
        compare(recovery.visible, false, "Do not offer recovery for a connected VPN")
        controller.online = false
        controller.canDisconnect = false
        controller.connectionState = "Disconnected"
        protection.phase = "idle_open"
        protection.protectedObserved = false
        protection.available = false
        compare(recovery.visible, false, "An expired idle status does not establish a block")
        protection.phase = "recovery_protected"
        protection.protectedObserved = true
        compare(recovery.visible, true)
        tray.protectionSettingsRequested.connect(() => { ++controller.recoveryPageRequests })
        recovery.triggered()
        compare(controller.recoveryPageRequests, 1, "Open Settings so the user can give consent")
        compare(controller.releases, 0)
        compare(controller.recoveries, 0)
    }

    function visibleText(item) {
        if (!item || item.visible === false) return ""
        let text = item.text === undefined ? "" : String(item.text) + "\n"
        for (const child of item.children || []) text += visibleText(child)
        return text
    }

    function startRecovery() {
        protection.phase = "recovery_protected"
        protection.protectedObserved = true
        protection.available = false
        const settings = createTemporaryObject(settingsComponent, testCase)
        verify(settings !== null)
        const consent = findChild(settings, "releaseProtectionConsent")
        const button = findChild(settings, "protectionRecoveryButton")
        verify(consent !== null && button !== null)
        compare(button.enabled, false)
        consent.checked = true
        consent.clicked()
        compare(button.enabled, true)
        button.clicked()
        compare(controller.recoveries, 1)
        return settings
    }

    function test_settingsShowsRecoveryOutcome() {
        const settings = startRecovery()
        tryVerify(() => visibleText(settings).includes(runningText), 1000, "Recovery progress was not visible")
        const progress = findChild(settings, "protectionRecoveryProgress")
        verify(progress !== null && progress.running && progress.visible)
        controller.protectionRecoveryBusy = false
        controller.protectionRecoveryMessage = restoredText
        protection.phase = "idle_open"
        protection.protectedObserved = false
        controller.presentationChanged()
        compare(progress.running, false)
        tryVerify(() => visibleText(settings).includes(restoredText), 1000, "Recovery success disappeared when the block lifted")
    }

    function test_settingsShowsSpecificRecoveryFailure() {
        controller.denyRecovery = true
        const settings = startRecovery()
        tryVerify(() => visibleText(settings).includes(deniedText), 1000, "The recovery result lost the administrator confirmation detail")
        verify(!visibleText(settings).includes("Could not restore the connection. Try again."))
    }
}
