import QtQuick
import QtTest
import Devour

TestCase {
    id: testCase
    name: "ProtectionPanelFakeRuntime"
    when: windowShown
    width: 400
    height: 900
    visible: true
    Component { id: panelComponent; ProtectionPanel { width: 380 } }
    function test_managedAwgCapabilityRequiresFreshConsent() {
        const panel = createTemporaryObject(panelComponent, testCase, { controller: testDriver.controller.protectionController })
        verify(panel !== null)
        const control = testDriver.controller.protectionController
        const pause = findChild(panel, "pauseProtection900")
        testDriver.setManagedAwgProtectionCapability(false)
        tryCompare(control, "pauseAllowed", false)
        compare(pause.enabled, false)
        testDriver.setManagedAwgProtectionCapability(true)
        tryCompare(control, "pauseAllowed", true)
        compare(pause.enabled, false)
        mouseClick(findChild(panel, "pauseProtectionConsent"))
        compare(pause.enabled, true)
        testDriver.setManagedAwgProtectionCapability(false)
        tryCompare(control, "pauseAllowed", false)
        tryCompare(panel, "pauseConsent", false)
        compare(pause.enabled, false)
    }

    function init() {
        testDriver.reset()
        // This suite also runs alone. Construct the fake lifecycle runtime
        // before asking it for authenticated protection status.
        testDriver.startLifecycle()
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "clientProfileReady", true)
        tryCompare(testDriver.controller, "clientPolicyBusy", false)
        testDriver.setProtectionFixture(false, false, 900)
        // A read-only refresh is not busy. Wait for the seeded authority
        // before clicking controls or retaining its generation for this case.
        tryCompare(testDriver.controller.protectionController, "refreshing", false)
        tryCompare(testDriver.controller.protectionController, "available", true)
        tryCompare(testDriver.controller.protectionController, "busy", false)
        tryCompare(testDriver.controller.protectionController, "phase", "online_protected")
        tryCompare(testDriver.controller.protectionController, "mode", "normal")
    }

    function test_protectedDisconnectedStatusPreservesAutomaticNetworkWait() {
        testDriver.controller.start()
        tryCompare(testDriver.controller, "online", true)
        verify(testDriver.connectionRequested())
        const generation = testDriver.requestGeneration()
        testDriver.waitForNetwork()
        compare(testDriver.controller.online, false)
        verify(testDriver.connectionRequested())
        testDriver.setProtectionDisconnectedFixture()
        tryCompare(testDriver.controller.protectionController, "phase", "disconnected_protected")
        tryCompare(testDriver.controller.protectionController, "busy", false)
        compare(testDriver.controller.online, false)
        verify(testDriver.connectionRequested())
        compare(testDriver.requestGeneration(), generation)
        compare(testDriver.protectionMutationCount(), 0)
    }

    function test_lateProtectedDisconnectedStatusCannotCancelActiveRequest() {
        testDriver.controller.start()
        tryCompare(testDriver.controller, "online", true)
        const generation = testDriver.requestGeneration()
        testDriver.setProtectionDisconnectedFixture()
        tryCompare(testDriver.controller.protectionController, "phase", "disconnected_protected")
        tryCompare(testDriver.controller.protectionController, "busy", false)
        verify(testDriver.connectionRequested())
        compare(testDriver.requestGeneration(), generation)
        compare(testDriver.protectionMutationCount(), 0)
        // The current fake native health remains authoritative for the active
        // path; an older service status cannot destroy that path's cache.
        compare(testDriver.controller.online, true)
    }

    function test_pauseRequiresExplicitConsentAndExactDuration() {
        const control = testDriver.controller.protectionController
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        verify(panel !== null)
        const pause = findChild(panel, "pauseProtection900")
        verify(pause !== null)
        compare(pause.enabled, false)
        verify(!control.requestPause(900, false))
        compare(testDriver.protectionMutationCount(), 0)
        mouseClick(findChild(panel, "pauseProtectionConsent"))
        compare(pause.enabled, true)
        mouseClick(pause)
        tryCompare(control, "phase", "paused_open")
        tryCompare(control, "busy", false)
        compare(testDriver.protectionPauseSeconds(), 900)
        compare(testDriver.protectionMutationCount(), 1)
        compare(panel.pauseConsent, false)
        compare(testDriver.controller.online, false)
        compare(control.remainingPauseSeconds, 900)
    }

    function test_strictPauseIsUnavailableAndModeIsAuthoritative() {
        testDriver.setProtectionFixture(true, false, 0)
        tryCompare(testDriver.controller.protectionController, "mode", "strict")
        const control = testDriver.controller.protectionController
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        compare(findChild(panel, "pauseProtectionConsent").enabled, false)
        verify(!control.requestPause(300, true))
        compare(testDriver.protectionMutationCount(), 0)
        compare(findChild(panel, "protectionMode_strict").selected, true)
    }
    function test_strictModeNeedsExplicitConfirmation() {
        const control = testDriver.controller.protectionController
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        const strict = findChild(panel, "protectionMode_strict")
        verify(strict.enabled)
        mouseClick(strict)
        const confirmation = findChild(panel, "strictModeConfirmation")
        verify(confirmation !== null)
        tryCompare(confirmation, "opened", true)
        compare(testDriver.protectionMutationCount(), 0)
        compare(control.mode, "normal")
        verify(findChild(panel, "strictModeConfirmationWarning").text.length > 0)
        confirmation.reject()
        compare(control.mode, "normal")
        compare(testDriver.protectionMutationCount(), 0)
        mouseClick(strict)
        confirmation.accept()
        tryCompare(control, "mode", "strict")
        compare(testDriver.protectionMutationCount(), 1)
        compare(findChild(panel, "strictModeCoexistenceWarning").visible, true)
    }

    function test_policyRestrictionStillOffersExplicitRelease() {
        const control = testDriver.controller.protectionController
        testDriver.setPolicy(true, false, 3600000)
        tryCompare(testDriver.controller, "clientPolicyRestricted", true)
        testDriver.controller.refreshProtectionStatus()
        tryCompare(control, "busy", false)
        compare(control.pauseAllowed, false)
        compare(control.releaseAllowed, true)
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        const release = findChild(panel, "releaseProtectionButton")
        compare(release.enabled, false)
        mouseClick(findChild(panel, "releaseProtectionConsent"))
        mouseClick(release)
        tryCompare(control, "phase", "idle_open")
        tryCompare(control, "busy", false)
        compare(testDriver.protectionMutationCount(), 1)
        compare(panel.releaseConsent, false)
    }

    function test_countdownComesFromServiceAndPanelIsPassive() {
        testDriver.setProtectionFixture(false, true, 731)
        const control = testDriver.controller.protectionController
        tryCompare(control, "phase", "paused_open")
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        verify(panel !== null)
        compare(control.remainingPauseSeconds, 731)
        wait(1100)
        compare(control.remainingPauseSeconds, 731)
        compare(testDriver.protectionMutationCount(), 0)
    }

    function test_consentDoesNotSurvivePolicyOrStateChange() {
        const control = testDriver.controller.protectionController
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        mouseClick(findChild(panel, "pauseProtectionConsent"))
        mouseClick(findChild(panel, "releaseProtectionConsent"))
        compare(panel.pauseConsent, true)
        compare(panel.releaseConsent, true)
        testDriver.setPolicy(true, false, 3600000)
        tryCompare(testDriver.controller, "clientPolicyRestricted", true)
        tryCompare(panel, "pauseConsent", false)
        compare(panel.releaseConsent, false)
        testDriver.setPolicy(false, false, 3600000)
        tryCompare(testDriver.controller, "clientPolicyRestricted", false)
        testDriver.controller.refreshProtectionStatus()
        tryCompare(control, "busy", false)
        compare(findChild(panel, "pauseProtection900").enabled, false)
        mouseClick(findChild(panel, "releaseProtectionConsent"))
        compare(panel.releaseConsent, true)
        testDriver.setProtectionFixture(true, false, 0)
        tryCompare(control, "mode", "strict")
        compare(panel.releaseConsent, false)
        compare(testDriver.protectionMutationCount(), 0)
    }

    function test_releaseConsentDisabledWhenServiceUnavailableAndClearedOnGenerationChange() {
        const control = testDriver.controller.protectionController
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        verify(panel !== null)
        const consent = findChild(panel, "releaseProtectionConsent")
        const release = findChild(panel, "releaseProtectionButton")
        verify(consent !== null)
        verify(release !== null)
        compare(control.releaseAllowed, true)
        mouseClick(consent)
        compare(panel.releaseConsent, true)
        compare(release.enabled, true)

        testDriver.setProtectionUnavailable()
        tryCompare(control, "releaseAllowed", false)
        compare(consent.enabled, false)
        compare(release.enabled, false)
        tryCompare(panel, "releaseConsent", false)
        mouseClick(release)
        compare(testDriver.protectionMutationCount(), 0)

        testDriver.setProtectionFixture(false, false, 900)
        tryCompare(control, "releaseAllowed", true)
        mouseClick(consent)
        compare(panel.releaseConsent, true)
        const revisionBeforeGenerationChange = control.consentRevision
        testDriver.advanceProtectionGeneration()
        tryVerify(function() { return control.consentRevision !== revisionBeforeGenerationChange })
        tryCompare(control, "releaseAllowed", true)
        compare(panel.releaseConsent, false)
        compare(testDriver.protectionMutationCount(), 0)
    }

    function test_sameGenerationAuthorityLossRequiresFreshPauseConsent() {
        const control = testDriver.controller.protectionController
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        const consent = findChild(panel, "pauseProtectionConsent")
        const pause = findChild(panel, "pauseProtection900")
        mouseClick(consent)
        compare(panel.pauseConsent, true)
        const generation = control.generationValue
        testDriver.setProtectionPauseAuthority(false, false)
        tryCompare(control, "pauseAllowed", false)
        tryCompare(panel, "pauseConsent", false)
        testDriver.setProtectionPauseAuthority(true, false)
        tryCompare(control, "pauseAllowed", true)
        compare(control.generationValue, generation)
        compare(pause.enabled, false)
        mouseClick(consent)
        compare(panel.pauseConsent, true)
        testDriver.setProtectionPauseAuthority(true, true)
        tryCompare(control, "profileExpired", true)
        tryCompare(panel, "pauseConsent", false)
        testDriver.setProtectionPauseAuthority(true, false)
        tryCompare(control, "pauseAllowed", true)
        compare(pause.enabled, false)
        compare(testDriver.protectionMutationCount(), 0)
    }
}
