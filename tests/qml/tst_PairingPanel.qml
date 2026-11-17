import QtQuick
import QtTest
import Devour
TestCase {
    id: testCase
    name: "PairingPanelFakeRuntime"
    when: windowShown
    width: 720
    height: 500
    visible: true
    Component { id: panelComponent; PairingPanel { width: 680 } }
    function init() {
        testDriver.reset()
        tryCompare(testDriver.controller, "clientPolicyBusy", false)
        testDriver.setPairingUnenrolledFixture()
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "clientNeedsAccessKey", true)
    }
    function test_friendInviteAndAccessKeyCannotEnterPaidOwnerPairing() {
        const panel = createTemporaryObject(panelComponent, testCase, {applicationController: testDriver.controller})
        verify(panel !== null)
        const field = findChild(panel, "devicePairingCode")
        const begin = findChild(panel, "devicePairingBegin")
        for (let input of ["inv_synthetic_friend", "https://t.me/fixture_bot?start=inv_synthetic",
                           "208H44RM2MB1E60S38DHR78Y3WTM"]) {
            field.text = input
            compare(begin.enabled, false)
            verify(!testDriver.controller.beginDevicePairing(input))
            compare(testDriver.pairingCallCount(), 0)
            compare(testDriver.controller.clientNeedsAccessKey, true)
        }
    }
    function test_codeIsSecretClearedAndApprovalRequired() {
        const panel = createTemporaryObject(panelComponent, testCase, {applicationController: testDriver.controller})
        verify(panel !== null)
        const field = findChild(panel, "devicePairingCode")
        const begin = findChild(panel, "devicePairingBegin")
        const complete = findChild(panel, "devicePairingComplete")
        field.text = "short"
        compare(begin.enabled, false)
        verify(!testDriver.controller.beginDevicePairing("short"))
        compare(testDriver.pairingCallCount(), 0)
        field.text = "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCD"
        compare(field.echoMode, TextInput.Password)
        compare(begin.enabled, true)
        mouseClick(begin)
        compare(field.text, "")
        tryVerify(function() { return testDriver.controller.devicePairing.state === "claimed" && !testDriver.controller.devicePairing.busy })
        compare(testDriver.controller.devicePairing.fingerprint, "RB-FAKE-FINGERPRINT")
        compare(complete.enabled, false)
        mouseClick(findChild(panel, "devicePairingPoll"))
        tryVerify(function() { return testDriver.controller.devicePairing.state === "approved" && !testDriver.controller.devicePairing.busy })
        compare(complete.enabled, true)
        mouseClick(complete)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "clientNeedsAccessKey", false)
        compare(testDriver.pairingCallCount(), 3)
        compare(testDriver.controller.online, false)
    }
    function test_enrolledDeviceCannotStartPairing() {
        testDriver.reset()
        testDriver.startLifecycle()
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        verify(!testDriver.controller.beginDevicePairing("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCD"))
        compare(testDriver.pairingCallCount(), 0)
    }
    function test_pastedCodeIsNotTruncatedAndWhitespaceIsAccepted() {
        const panel = createTemporaryObject(panelComponent, testCase, {applicationController: testDriver.controller})
        const field = findChild(panel, "devicePairingCode")
        const begin = findChild(panel, "devicePairingBegin")
        const valid = "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCD"
        field.text = valid + "X"
        compare(field.text.length, 41)
        compare(begin.enabled, false)
        verify(!testDriver.controller.beginDevicePairing(field.text))
        compare(testDriver.pairingCallCount(), 0)
        field.text = "  " + valid.slice(0, 20).toLowerCase() + "\n" + valid.slice(20).toLowerCase() + "  "
        compare(begin.enabled, true)
        mouseClick(begin)
        tryVerify(function() { return !testDriver.controller.devicePairing.busy })
        compare(testDriver.pairingCallCount(), 1)
    }
    function test_reservedCompletionCanBeRetriedExplicitly() {
        const panel = createTemporaryObject(panelComponent, testCase, {applicationController: testDriver.controller})
        verify(panel !== null)
        testDriver.setPairingCompletionPendingFixture()
        verify(testDriver.controller.beginDevicePairing("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCD"))
        tryVerify(function() { return !testDriver.controller.devicePairing.busy })
        verify(testDriver.controller.pollDevicePairing())
        tryVerify(function() { return testDriver.controller.devicePairing.state === "completion_pending" && !testDriver.controller.devicePairing.busy })
        const complete = findChild(panel, "devicePairingComplete")
        compare(complete.enabled, true)
        compare(testDriver.controller.online, false)
        mouseClick(complete)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "clientNeedsAccessKey", false)
        compare(testDriver.pairingCallCount(), 3)
        compare(testDriver.controller.online, false)
    }
}
