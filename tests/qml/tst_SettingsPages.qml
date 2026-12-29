import QtQuick
import QtQuick.Controls.Basic
import QtTest
import Devour

TestCase {
    id: testCase
    name: "SimpleSettingsPages"
    when: windowShown
    width: 440
    height: 800
    visible: true
    property int currentPage: 0

    // The offscreen QPA has no native Windows font database. Geometry checks
    // must use the same actual UI font as the desktop and PNG harness.
    FontLoader {
        id: applicationUiFont
        source: Qt.platform.os === "windows" ? "file:///C:/Windows/Fonts/segoeui.ttf" : ""
    }

    QtObject {
        id: testPreferences
        property bool launchAtSignInAvailable: true
        property bool launchAtSignIn: false
        property bool connectOnStart: false
        property bool startInTray: false
        property string language: ""
        property string diagnosticsFolder: ""
        function reset() {}
    }

    RouteSettings {
        id: route
        applicationController: testDriver.controller
        connectionLocked: testDriver.controller.canDisconnect
        catalogEnforced: testDriver.controller.clientLifecycleConfigured
        catalogBusy: testDriver.controller.clientCatalogBusy
        catalogReady: testDriver.controller.clientCatalogReady
        catalogProtocols: testDriver.controller.clientCatalogProtocols
    }

    SettingsPage {
        id: settings
        anchors.fill: parent
        visible: testCase.currentPage === 0
        applicationController: testDriver.controller
        routeSettings: route
    }
    ConnectionPage {
        id: connection
        anchors.fill: parent
        visible: testCase.currentPage === 1
        routeSettings: route
    }
    ApplicationSettingsPage {
        id: application
        anchors.fill: parent
        visible: testCase.currentPage === 2
        applicationController: testDriver.controller
        preferences: testPreferences
    }
    ActivationPage {
        id: keys
        anchors.fill: parent
        visible: testCase.currentPage === 3
        applicationController: testDriver.controller
    }

    Component {
        id: shellComponent
        App {
            visible: true
            applicationController: testDriver.controller
            preferences: testPreferences
            suppressAutoConnect: true
        }
    }
    Component {
        id: resetPageComponent
        ApplicationSettingsPage {
            anchors.fill: parent
            applicationController: QtObject {
                property var protectionController: null
                property var devicesController: null
                property bool applicationResetBusy: false
                property string applicationResetError: ""
                signal applicationResetChanged()
                property var owners: []
                function resetApplicationData(drafts, preferences, routingRules) {
                    owners = [drafts, preferences, routingRules]
                    return true
                }
            }
        }
    }
    Component {
        id: settingsOwnerComponent
        QtObject { property string language: "de" }
    }
    Component {
        id: privacyNoticeComponent
        QtObject { property bool accepted: false }
    }

    function init() {
        // Activation/exit publications replace arrays reactively. A stale
        // index must never produce an undefined label during these transitions.
        failOnWarning(/RouteSettings.*(TypeError|undefined)/)
        if (Qt.platform.os === "windows") {
            tryCompare(applicationUiFont, "status", FontLoader.Ready)
            application.font.family = applicationUiFont.name
        }
        currentPage = 0
        testDriver.reset()
        testDriver.startLifecycle()
        tryCompare(testDriver.controller, "clientProfileReady", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "clientPolicyBusy", false)
        testDriver.setProtectionIdleFixture()
        const control = testDriver.controller.protectionController
        tryCompare(control, "available", true)
        tryCompare(control, "phase", "idle_open")
        tryCompare(control, "refreshing", false)
        route.protocolPinned = false
        route.protocolIndex = 0
        route.acceptCurrentProtocolChoice()
        keys.keyText = ""
        keys.attempted = false
    }

    function cleanup() {
        testDriver.releaseProtectionPoll()
    }

    function cleanupTestCase() { testDriver.shutdown() }

    function visibleText(item) {
        if (!item || item.visible === false) return ""
        let text = item.text === undefined ? "" : String(item.text) + "\n"
        if (item.placeholderText !== undefined) text += String(item.placeholderText) + "\n"
        const children = item.children || []
        for (let index = 0; index < children.length; ++index) text += visibleText(children[index])
        return text
    }

    function checkNoWindowsAccounts() {
        compare(findChild(application, "windowsUsersReloadButton"), null)
        compare(findChild(application, "windowsUsersApplyButton"), null)
        const text = visibleText(application)
        verify(!/S-1-5-|Windows users|Пользователи Windows|C:\\Users\\/i.test(text))
    }

    Component {
        id: aboutComponent
        AboutPage {
            anchors.fill: parent
            applicationController: testDriver.controller
        }
    }

    Component {
        id: updatesComponent
        QtObject {
            property string checkState: "idle"
            property bool canCheck: true
            property string installedVersion: "0.7.2"
            property string version: ""
            property int checks: 0
            function checkNow() { ++checks }
        }
    }

    function test_updateCheckShowsItsStateAndRunsOnRequest() {
        compare(findChild(settings, "checkForUpdatesRow"), null)
        compare(findChild(settings, "updateNotice"), null)
        compare(findChild(application, "checkForUpdatesRow"), null)
        currentPage = -1
        const about = createTemporaryObject(aboutComponent, testCase)
        const row = findChild(about, "checkForUpdatesRow")
        verify(row !== null)
        verify(findChild(about, "updateNotice") !== null)
        const updates = createTemporaryObject(updatesComponent, testCase)
        row.updates = updates
        verify(row.visible && row.enabled)
        // Found without scrolling as soon as About opens.
        tryVerify(() => row.height > 0 && row.mapToItem(about, 0, row.height).y <= about.height)
        // The installed version already stands right above the row.
        compare(row.value, "")
        row.clicked()
        compare(updates.checks, 1)
        updates.checkState = "checking"
        updates.canCheck = false
        verify(!row.enabled)
        compare(row.value, "Checking for updates")
        updates.canCheck = true
        updates.checkState = "current"
        compare(row.value, "Version 0.7.2 is the latest")
        updates.version = "0.7.3"
        updates.checkState = "available"
        compare(row.value, "Version 0.7.3 is available")
        updates.checkState = "failed"
        verify(row.enabled)
        compare(row.value, "Could not check for updates. Try again.")
        // The signed update feed has no check of its own to run.
        updates.checkState = ""
        verify(!row.visible)
    }

    function test_resetIsToldAboutEveryOwnerOfSettings() {
        const split = createTemporaryObject(settingsOwnerComponent, testCase)
        const rules = createTemporaryObject(settingsOwnerComponent, testCase)
        const language = createTemporaryObject(settingsOwnerComponent, testCase)
        const reset = page => {
            findChild(page, "resetApplicationRow").clicked()
            verify(page.confirmReset)
            findChild(page, "confirmResetButton").clicked()
            return page.applicationController.owners
        }
        const desktop = createTemporaryObject(resetPageComponent, testCase,
            { preferences: testPreferences, splitDrafts: split, routingRules: rules })
        compare(reset(desktop), [split, testPreferences, rules])
        // Phones have no preferences object, only the language of their own.
        const phone = createTemporaryObject(resetPageComponent, testCase,
            { languagePreference: language, routingRules: rules })
        compare(reset(phone), [null, language, rules])

        // The window hands its own objects to the page.
        const shell = createTemporaryObject(shellComponent, testCase, { splitTunnel: split, routingRules: rules })
        verify(shell !== null)
        shell.showTab(shell.settingsTabIndex)
        const settingsStack = findChild(shell.contentItem, "settingsStack")
        settingsStack.currentItem.applicationRequested()
        tryCompare(settingsStack, "depth", 2)
        tryCompare(settingsStack, "busy", false)
        const page = settingsStack.currentItem
        verify(findChild(page, "resetApplicationRow") !== null)
        compare(page.splitDrafts, split)
        compare(page.routingRules, rules)
        compare(page.languagePreference, testPreferences)
    }

    function test_privacyPolicyOpensFromAbout() {
        const shell = createTemporaryObject(shellComponent, testCase)
        verify(shell !== null)
        // Without a notice to accept, nothing covers the app.
        compare(findChild(shell.contentItem, "privacyNotice"), null)
        shell.showTab(shell.settingsTabIndex)
        const settingsStack = findChild(shell.contentItem, "settingsStack")
        verify(settingsStack !== null)
        settingsStack.currentItem.aboutRequested()
        tryCompare(settingsStack, "depth", 2)
        tryCompare(settingsStack, "busy", false)
        const row = findChild(settingsStack.currentItem, "privacyPolicyRow")
        verify(row !== null && row.visible && row.enabled)
        row.clicked()
        tryCompare(settingsStack, "depth", 3)
        tryCompare(settingsStack, "busy", false)
        const text = findChild(settingsStack.currentItem, "privacyPolicyText")
        verify(text !== null)
        tryVerify(() => text.text.length > 5000)
        settingsStack.currentItem.backRequested()
        tryCompare(settingsStack, "depth", 2)
    }

    function test_privacyNoticeBlocksTheAppUntilAccepted() {
        const state = createTemporaryObject(privacyNoticeComponent, testCase)
        const shell = createTemporaryObject(shellComponent, testCase, { privacyNotice: state })
        verify(shell !== null)
        const notice = findChild(shell.contentItem, "privacyNotice")
        verify(notice !== null)
        const settingsStack = findChild(shell.contentItem, "settingsStack")
        verify(settingsStack !== null && !settingsStack.enabled)
        findChild(notice, "privacyNoticeAcceptButton").clicked()
        compare(state.accepted, true)
        tryVerify(() => findChild(shell.contentItem, "privacyNotice") === null)
        verify(settingsStack.enabled)
    }

    function test_serversTabOwnsProviderSections() {
        const shell = createTemporaryObject(shellComponent, testCase)
        verify(shell !== null)
        const servers = findChild(shell.contentItem, "serversStack")
        verify(servers !== null)
        shell.showTab(shell.serversTabIndex)
        tryCompare(servers, "depth", 1)

        const entriesButton = findChild(servers.currentItem, "serverDirectoryEntries")
        entriesButton.clicked()
        tryCompare(servers, "depth", 2)
        compare(servers.currentItem.showPool, false)
        servers.pop(null, StackView.Immediate)
        tryCompare(servers, "depth", 1)
        tryCompare(servers, "busy", false)

        const exitsButton = findChild(servers.currentItem, "serverDirectoryExits")
        exitsButton.clicked()
        tryCompare(servers, "depth", 2)
        verify(findChild(servers.currentItem, "locationsStatus") !== null)
        servers.pop(null, StackView.Immediate)
        tryCompare(servers, "depth", 1)
        tryCompare(servers, "busy", false)

        compare(findChild(servers.currentItem, "serverDirectorySaved"), null)

        shell.showTab(shell.keysTabIndex)
        const keysStack = findChild(shell.contentItem, "keysStack")
        keysStack.currentItem.savedKeysRequested()
        tryCompare(keysStack, "depth", 2)
        compare(keysStack.currentItem.showPool, true)

        shell.showTab(shell.settingsTabIndex)
        const settingsStack = findChild(shell.contentItem, "settingsStack")
        const settingsRoot = settingsStack.currentItem
        compare(findChild(settingsRoot, "serversSettingsRow"), null)
        compare(findChild(settingsRoot, "locationsSettingsRow"), null)
        compare(findChild(settingsRoot, "serverDirectorySettingsRow"), null)
    }

    function test_settingsAndKeysStaySimpleBeforeActivation() {
        testDriver.setPairingUnenrolledFixture()
        tryCompare(testDriver.controller, "clientNeedsAccessKey", true)
        compare(findChild(settings, "activationSettingsRow"), null)
        verify(findChild(settings, "applicationSettingsRow").visible)
        verify(findChild(settings, "connectionSettingsRow").visible)
        currentPage = 3
        const text = visibleText(keys)
        verify(!/\bbot\b|telegram|бот/i.test(text))
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        const field = findChild(keys, "accessKeyField")
        const showActivation = !testDriver.controller.demoMode
        compare(field.visible, showActivation)
        compare(findChild(keys, "activateButton").visible, showActivation)
        compare(findChild(keys, "otherConnectionMethodsButton").visible, showActivation)
        compare(field.placeholderText, "Paste the access key")
    }

    function test_connectionBeforeAndAfterActivation() {
        currentPage = 1
        const protocol = findChild(connection, "tunnelProtocolSetting")
        const choice = findChild(connection, "tunnelProtocolChoice")
        verify(protocol !== null && protocol.visible)
        route.protocolPinned = true
        compare(choice.model.length, 5)
        const expected = ["wireguard", "amneziawg", "xray", "hysteria2", "openvpn"]
        for (let index = 0; index < expected.length; ++index) {
            compare(choice.model[index].catalogCode, expected[index])
        }
        verify(choice.visible && choice.enabled)
        testDriver.setPairingUnenrolledFixture()
        tryCompare(testDriver.controller, "clientNeedsAccessKey", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        const demo = testDriver.controller.demoMode
        compare(findChild(connection, "connectionActivationHint").visible, !demo)
        compare(protocol.visible, demo)
        compare(findChild(connection, "adaptiveRoutingSetting").visible, demo)
        compare(findChild(connection, "openVpnLanSetting").visible, demo && connection.lanVpnSupported)
        compare(findChild(connection, "customServerSetting").visible, false)
        const text = visibleText(connection)
        verify(!/failed|experienced users|catalog|ошиб/i.test(text))
        if (!demo) verify(!/unavailable/i.test(text))
        else if (!testDriver.controller.clientCatalogReady) {
            verify(!choice.enabled)
            verify(route.catalogProtocolStatus.length > 0)
        }
        compare(testDriver.agentEventCount(), 0)
    }

    function test_applicationNormalHasMarginsAndNoAccounts() {
        currentPage = 2
        const panel = findChild(application, "protectionPanel")
        const status = findChild(application, "protectionStatusLabel")
        const strict = findChild(application, "protectionMode_strict")
        const recovery = findChild(application, "protectionRecoveryActions")
        verify(panel !== null && status !== null && strict !== null && recovery !== null)
        wait(0)
        const point = panel.mapToItem(application, 0, 0)
        verify(point.x >= 27, "Protection card must keep the page's left margin")
        verify(point.x + panel.width <= application.width - 27, "Protection card must keep the right margin")
        verify(status.text.length > 0)
        compare(status.lineCount, 1)
        compare(strict.selected, false)
        compare(recovery.visible, false)
        checkNoWindowsAccounts()
        testDriver.setPairingUnenrolledFixture()
        tryCompare(testDriver.controller, "clientNeedsAccessKey", true)
        checkNoWindowsAccounts()
    }

    function test_protectionPollKeepsLayoutAndRecoveryNeedsActualState() {
        currentPage = 2
        const control = testDriver.controller.protectionController
        const panel = findChild(application, "protectionPanel")
        const status = findChild(application, "protectionStatusLabel")
        const strict = findChild(application, "protectionMode_strict")
        const recovery = findChild(application, "protectionRecoveryActions")
        wait(0)
        const text = status.text
        const height = panel.height
        const strictEnabled = strict.enabled
        testDriver.holdNextProtectionPoll()
        testDriver.controller.refreshProtectionStatus()
        tryVerify(function() { return testDriver.protectionPollEntered() })
        compare(control.refreshing, true)
        compare(control.busy, false)
        compare(control.available, true)
        compare(status.text, text)
        compare(panel.height, height)
        compare(strict.enabled, strictEnabled)
        compare(recovery.visible, false)
        testDriver.releaseProtectionPoll()
        tryCompare(control, "refreshing", false)
        compare(status.text, text)
        compare(testDriver.protectionMutationCount(), 0)
        // An unavailable read alone must not invent recovery controls when
        // the last authenticated observation was ordinary idle/open.
        testDriver.setProtectionUnavailable()
        tryCompare(control, "available", false)
        tryCompare(control, "refreshing", false)
        compare(recovery.visible, false)
        testDriver.setProtectionRecoveryFixture()
        tryCompare(control, "phase", "recovery_protected")
        tryCompare(control, "refreshing", false)
        verify(recovery.visible)
        testDriver.setProtectionUnavailable()
        tryCompare(control, "available", false)
        tryCompare(control, "refreshing", false)
        // A lost poll must also not hide a real recovery state already known
        // from an authenticated reply.
        compare(recovery.visible, true)
    }

    function test_threeProtectionModesApplyImmediatelyAndSurvivePolling() {
        currentPage = 2
        testDriver.setProtectionNoBlockingFixture()
        const control = testDriver.controller.protectionController
        tryCompare(control, "mode", "no_blocking")
        tryCompare(control, "busy", false)
        const none = findChild(application, "protectionMode_no_blocking")
        const normal = findChild(application, "protectionMode_normal")
        const strict = findChild(application, "protectionMode_strict")
        const warning = findChild(application, "protectionModeExplanation_strict")
        const coexistenceWarning = findChild(application, "strictModeCoexistenceWarning")
        verify(none !== null && normal !== null && strict !== null && warning !== null
               && coexistenceWarning !== null)
        verify(none.selected && !normal.selected && !strict.selected)
        verify(warning.text.length > 0 && warning.visible)
        compare(findChild(application, "strictProtectionSwitch"), null)
        const before = testDriver.protectionMutationCount()
        normal.clicked()
        tryCompare(control, "mode", "normal")
        tryCompare(control, "busy", false)
        compare(testDriver.protectionMutationCount(), before + 1)
        strict.clicked()
        const confirmation = findChild(application, "strictModeConfirmation")
        verify(confirmation !== null)
        tryCompare(confirmation, "opened", true)
        const message = findChild(confirmation, "strictModeConfirmationWarning")
        verify(message.implicitHeight > 0)
        tryVerify(() => message.height >= message.implicitHeight - 1)
        compare(control.mode, "normal")
        compare(testDriver.protectionMutationCount(), before + 1)
        confirmation.reject()
        tryCompare(confirmation, "opened", false)
        compare(control.mode, "normal")
        compare(testDriver.protectionMutationCount(), before + 1)
        strict.clicked()
        tryCompare(confirmation, "opened", true)
        confirmation.accept()
        tryCompare(control, "mode", "strict")
        tryCompare(control, "busy", false)
        verify(coexistenceWarning.visible)
        compare(testDriver.protectionMutationCount(), before + 2)
        none.clicked()
        tryCompare(control, "mode", "no_blocking")
        tryCompare(control, "busy", false)
        compare(control.protectedObserved, false)
        compare(testDriver.protectionMutationCount(), before + 3)
        compare(coexistenceWarning.visible, false)
        const modeChoice = findChild(application, "protectionModeChoice")
        // Mode/busy publish before QtQuick.Layouts finishes hiding the Strict
        // warning. Capture settled NoBlocking geometry, not the previous mode.
        verify(waitForPolish(modeChoice), "NoBlocking layout must settle before polling")
        // On a busy computer one polish can still carry the previous mode.
        let height = -1
        let repeats = 0
        tryVerify(() => {
            repeats = modeChoice.height === height ? repeats + 1 : 0
            height = modeChoice.height
            return repeats >= 5
        })
        testDriver.holdNextProtectionPoll()
        testDriver.controller.refreshProtectionStatus()
        tryVerify(function() { return testDriver.protectionPollEntered() })
        verify(none.selected && normal.enabled && strict.enabled)
        compare(modeChoice.height, height)
        testDriver.releaseProtectionPoll()
        tryCompare(control, "refreshing", false)
        verify(none.selected)
        compare(testDriver.protectionMutationCount(), before + 3)
    }

    function test_disableBlockingRemainsAvailableDuringSlowConnect() {
        currentPage = 2
        const control = testDriver.controller.protectionController
        const before = testDriver.protectionMutationCount()
        // The driver uses the production runAgentCall nested event loop,
        // advances the observation clock beyond freshness, and requires the
        // authenticated fake runtime to receive NoBlocking before Connect
        // returns. There is no native network or installed service involved.
        verify(testDriver.disableBlockingDuringSimulatedSlowConnect())
        tryCompare(control, "mode", "no_blocking")
        tryCompare(control, "busy", false)
        compare(control.protectedObserved, false)
        compare(testDriver.protectionMutationCount(), before + 1)
        verify(findChild(application, "protectionMode_no_blocking").selected)
    }
}
