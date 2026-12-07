import QtQuick
import QtQuick.Controls.Basic
import QtTest
import Devour

// Opt-in artefacts of the actual application shell. All runtime and tunnel
// operations are served by ApplicationControllerQuickTest's in-memory fakes;
// no installed agent, owner key, network or platform settings are used.
TestCase {
    id: testCase
    name: "HomeScreenshots"
    when: windowShown
    width: 440
    height: 800

    SystemPalette { id: observedSystemPalette }
    SystemPalette { id: observedDisabledPalette; colorGroup: SystemPalette.Disabled }

    QtObject {
        id: renderPreferences
        property bool startedAtSignIn: false
        property bool launchAtSignInAvailable: true
        property bool launchAtSignIn: false
        property bool connectOnStart: false
        property bool startInTray: false
        property string language: "ru"
        property string diagnosticsFolder: ""
        function reset() {}
    }

    App {
        id: shell
        applicationController: testDriver.controller
        preferences: renderPreferences
        width: 440
        height: 800
        // Offscreen QPA has a short default screen. Exercise the fixed desktop
        // layout at 440x800 rather than the short-monitor fallback.
        screenAvailableHeight: 1000
        // QuickTest initializes the Basic theme before applicationAvailable.
        // Pass the real process palette through the root window so this
        // harness has the same inheritance as main.cpp's early palette setup.
        palette.window: observedSystemPalette.window
        palette.windowText: observedSystemPalette.windowText
        palette.base: observedSystemPalette.base
        palette.alternateBase: observedSystemPalette.alternateBase
        palette.text: observedSystemPalette.text
        palette.placeholderText: observedSystemPalette.placeholderText
        palette.button: observedSystemPalette.button
        palette.buttonText: observedSystemPalette.buttonText
        palette.highlight: observedSystemPalette.highlight
        palette.highlightedText: observedSystemPalette.highlightedText
        palette.toolTipBase: "#111a28"
        palette.toolTipText: "#f3f7fc"
        palette.mid: observedSystemPalette.mid
        palette.dark: observedSystemPalette.dark
        palette.disabled.text: observedDisabledPalette.text
        palette.disabled.buttonText: observedDisabledPalette.buttonText
        palette.disabled.windowText: observedDisabledPalette.windowText
        palette.disabled.button: observedDisabledPalette.button
        palette.disabled.base: observedDisabledPalette.base
    }

    function init() {
        if (testDriver.homeScreenshotDirectory.length === 0) {
            skip("Only the explicit offscreen screenshot harness writes PNG files")
        }
        testDriver.reset()
        testDriver.startLifecycle()
        tryCompare(testDriver.controller, "clientProfileReady", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "clientPolicyBusy", false)
        testDriver.setProtectionIdleFixture()
        tryCompare(testDriver.controller.protectionController, "available", true)
        tryCompare(testDriver.controller.protectionController, "phase", "idle_open")
        const settingsStack = findChild(shell.contentItem, "settingsStack")
        verify(settingsStack !== null)
        settingsStack.pop(null, StackView.Immediate)
        shell.showTab(shell.homeTabIndex)
        shell.show()
        // The app pins its own fixed size; a short offscreen screen gets a
        // shorter window, exactly as on a real one.
        tryVerify(function() { return shell.visible && shell.width === shell.desktopWidth
            && shell.height === shell.desktopHeight })
    }

    function save(name) {
        // Finish layout and the production button/colour transitions before
        // grabbing. The software/offscreen renderer never maps a desktop UI.
        wait(350)
        verify(testDriver.saveHomeScreenshot(shell, name), "Could not save " + name)
    }

    function cleanup() {
        testDriver.releaseActivation(false)
        if (testDriver.controller.canDisconnect) {
            testDriver.controller.stop()
            tryCompare(testDriver.controller, "connectionState", "Disconnected")
        }
    }

    function cleanupTestCase() {
        shell.quitting = true
        shell.close()
        testDriver.shutdown()
    }

    function test_homeNotActivated() {
        testDriver.setPairingUnenrolledFixture()
        tryCompare(testDriver.controller, "clientNeedsAccessKey", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        const stack = findChild(shell.contentItem, "homeStack")
        verify(stack !== null && stack.currentItem !== null)
        compare(findChild(stack.currentItem, "accessKeyField"), null)
        const power = findChild(stack.currentItem, "connectionButton")
        verify(power !== null && power.visible)
        compare(power.activationRequired, false)
        save("home-not-activated.png")
    }

    function test_homeActivatedDisconnected() {
        compare(testDriver.controller.connectionState, "Disconnected")
        compare(testDriver.controller.clientNeedsAccessKey, false)
        save("home-activated-disconnected.png")
    }

    function test_homeConnected() {
        testDriver.useMultiTunnelAgent()
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        tryCompare(testDriver.controller, "standbyState", "Ready")
        testDriver.setTraffic(12800000, 2300000)
        save("home-connected.png")
    }

    function showSettings() {
        shell.showTab(shell.settingsTabIndex)
        const stack = findChild(shell.contentItem, "settingsStack")
        verify(stack !== null)
        tryCompare(stack, "depth", 1)
        tryCompare(stack, "busy", false)
        return stack
    }

    function requireKey() {
        testDriver.setPairingUnenrolledFixture()
        tryCompare(testDriver.controller, "clientNeedsAccessKey", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
    }

    function test_homeTemporaryExitCountry() {
        testDriver.setChosenExitRegion("pl")
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "exitRegion", "pl")
        const stack = findChild(shell.contentItem, "homeStack")
        verify(stack !== null && stack.currentItem !== null)
        findChild(stack.currentItem, "connectionButton").clicked()
        tryCompare(testDriver.controller, "connectionState", "Online")
        testDriver.submitExitProof("dk")
        compare(findChild(stack.currentItem, "temporaryExitCountry").visible, true)
        save("home-temporary-exit.png")
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
        testDriver.setChosenExitRegion("")
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
    }

    function test_settingsBeforeActivation() {
        requireKey()
        const stack = showSettings()
        compare(findChild(stack.currentItem, "activationSettingsRow"), null)
        save("settings-preactivation.png")
    }

    function test_settingsAfterActivation() {
        const stack = showSettings()
        compare(findChild(stack.currentItem, "activationSettingsRow"), null)
        save("settings-activated.png")
    }

    function test_connectionBeforeActivation() {
        requireKey()
        const stack = showSettings()
        findChild(stack.currentItem, "connectionSettingsRow").clicked()
        tryCompare(stack, "depth", 2)
        tryCompare(stack, "busy", false)
        verify(findChild(stack.currentItem, "connectionActivationHint").visible)
        save("connections-preactivation.png")
    }

    function test_connectionAfterActivation() {
        const stack = showSettings()
        findChild(stack.currentItem, "connectionSettingsRow").clicked()
        tryCompare(stack, "depth", 2)
        tryCompare(stack, "busy", false)
        const protocol = findChild(stack.currentItem, "tunnelProtocolSetting")
        protocol.toggled(true)
        const choice = findChild(stack.currentItem, "tunnelProtocolChoice")
        verify(choice.visible && choice.enabled)
        compare(choice.count, 5)
        save("connections-activated.png")
        choice.popup.open()
        tryCompare(choice.popup, "visible", true)
        save("connections-protocols.png")
        choice.popup.close()
    }

    function test_applicationNormal() {
        requireKey()
        testDriver.setProtectionIdleFixture()
        tryCompare(testDriver.controller.protectionController, "phase", "idle_open")
        const stack = showSettings()
        findChild(stack.currentItem, "applicationSettingsRow").clicked()
        tryCompare(stack, "depth", 2)
        tryCompare(stack, "busy", false)
        compare(findChild(stack.currentItem, "windowsUsersReloadButton"), null)
        compare(findChild(stack.currentItem, "protectionRecoveryActions").visible, false)
        const observedSwitch = findChild(stack.currentItem, "protectionMode_strict")
        console.log("RENDER_PALETTE system window/text/base/buttonText",
            observedSystemPalette.window, observedSystemPalette.text,
            observedSystemPalette.base, observedSystemPalette.buttonText,
            "shell window/text/base/buttonText", shell.palette.window,
            shell.palette.text, shell.palette.base, shell.palette.buttonText,
            "strict windowText/buttonText", observedSwitch.palette.windowText,
            observedSwitch.palette.buttonText)
        save("application-normal.png")
        const panel = findChild(stack.currentItem, "protectionPanel")
        let flickable = panel.parent
        while (flickable && flickable.contentY === undefined) flickable = flickable.parent
        verify(flickable !== null && flickable.contentItem !== undefined)
        const position = panel.mapToItem(flickable.contentItem, 0, 0)
        flickable.contentY = Math.max(0, Math.min(position.y - 16,
            flickable.contentHeight - flickable.height))
        save("application-protection-normal.png")
    }

    function test_protectionModes079() {
        requireKey()
        testDriver.setProtectionNoBlockingFixture()
        const control = testDriver.controller.protectionController
        tryCompare(control, "mode", "no_blocking")
        tryCompare(control, "busy", false)
        const stack = showSettings()
        findChild(stack.currentItem, "applicationSettingsRow").clicked()
        tryCompare(stack, "depth", 2)
        tryCompare(stack, "busy", false)
        const panel = findChild(stack.currentItem, "protectionPanel")
        verify(panel !== null)
        verify(findChild(panel, "protectionMode_no_blocking").selected)
        compare(findChild(panel, "protectionRecoveryActions").visible, false)
        let flickable = panel.parent
        while (flickable && flickable.contentY === undefined) flickable = flickable.parent
        verify(flickable !== null && flickable.contentItem !== undefined)
        const position = panel.mapToItem(flickable.contentItem, 0, 0)
        flickable.contentY = Math.max(0, Math.min(position.y - 16,
            flickable.contentHeight - flickable.height))
        save("protection-modes-079.png")
    }

    function showKeys() {
        shell.showTab(shell.keysTabIndex)
        const stack = findChild(shell.contentItem, "keysStack")
        verify(stack !== null)
        tryCompare(stack, "depth", 1)
        tryCompare(stack, "busy", false)
        return stack.currentItem
    }

    function showKeyField(page) {
        const field = findChild(page, "accessKeyField")
        verify(field !== null && field.enabled)
        let flickable = field.parent
        while (flickable && flickable.contentY === undefined) flickable = flickable.parent
        verify(flickable !== null)
        const point = field.mapToItem(flickable.contentItem, 0, 0)
        flickable.contentY = Math.max(0, Math.min(point.y - 24,
            flickable.contentHeight - flickable.height))
        return field
    }

    function test_keysEmpty() {
        requireKey()
        const page = showKeys()
        page.keyText = ""
        page.attempted = false
        showKeyField(page)
        save("keys-empty.png")
    }

    function test_keysPending() {
        testDriver.setActivationPendingFixture()
        tryCompare(testDriver.controller, "clientRecoverable", true)
        const page = showKeys()
        page.keyText = ""
        showKeyField(page)
        verify(findChild(page, "enterAnotherKeyButton").enabled)
        save("keys-pending.png")
    }

    function test_keysFailed() {
        requireKey()
        const page = showKeys()
        // Public TEST-NET vector, never an owner's access key.
        page.keyText = "G004-1061-050R-3GG2-8A1C-60T3-GFSC-0721-S0ZC-E7DW"
        testDriver.holdNextActivation()
        page.submit()
        tryCompare(testDriver.controller, "clientLifecycleBusy", true)
        testDriver.releaseActivation(false)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        verify(page.failureText.length > 0)
        showKeyField(page)
        save("keys-failed.png")
    }

    function cleanKeyPage072() {
        const page = showKeys()
        page.keyText = ""
        page.attempted = false
        page.editingKey = false
        page.addingAccount = false
        page.replacingPendingKey = false
        page.completingPending = false
        compare(findChild(page, "otherConnectionMethodsPopup"), null)
        return page
    }

    function test_keysEmpty072() {
        requireKey()
        const page = cleanKeyPage072()
        verify(findChild(page, "accessKeyField").visible)
        verify(findChild(page, "pasteAccessKeyButton").visible)
        verify(!findChild(page, "enterAnotherKeyButton").visible)
        save("keys-empty-072.png")
    }

    function test_keysPending072() {
        testDriver.setActivationPendingFixture()
        tryCompare(testDriver.controller, "clientRecoverable", true)
        const page = cleanKeyPage072()
        verify(!findChild(page, "accessKeyField").visible)
        verify(findChild(page, "accessKeyStatusReason").visible)
        verify(findChild(page, "enterAnotherKeyButton").visible)
        save("keys-pending-072.png")
    }

    function test_keysActivated072() {
        const page = cleanKeyPage072()
        compare(testDriver.controller.clientProfileReady, true)
        // Public synthetic draft: the enrolled view must still show only its
        // static mask, never the field or the draft's content.
        page.keyText = "G004-1061-050R-3GG2-8A1C-60T3-GFSC-0721-S0ZC-E7DW"
        verify(!findChild(page, "accessKeyField").visible)
        verify(findChild(page, "activatedKeyCard").visible)
        verify(/[\u2022*]{2,}/.test(findChild(page, "currentKeyMask").text))
        save("keys-activated-072.png")
    }

    function test_keysEmpty073() {
        requireKey()
        const page = cleanKeyPage072()
        verify(findChild(page, "accessKeyField").visible)
        verify(!findChild(page, "enterAnotherKeyButton").visible)
        save("keys-empty-073.png")
    }

    function test_keysFilled073() {
        requireKey()
        const page = cleanKeyPage072()
        // A public TEST-NET vector, never an owner's credential or API call.
        page.keyText = "G004-1061-050R-3GG2-8A1C-60T3-GFSC-0721-S0ZF-336S-0K06-XXDE-Y0"
        const field = showKeyField(page)
        field.forceActiveFocus()
        verify(page.keyComplete && findChild(page, "activateButton").enabled)
        save("keys-filled-073.png")
    }

    function test_keysPending073() {
        testDriver.setActivationPendingFixture()
        tryCompare(testDriver.controller, "clientRecoverable", true)
        const page = cleanKeyPage072()
        verify(!findChild(page, "accessKeyField").visible)
        verify(findChild(page, "accessKeyStatusReason").visible)
        verify(findChild(page, "enterAnotherKeyButton").visible)
        save("keys-pending-073.png")
    }
}
