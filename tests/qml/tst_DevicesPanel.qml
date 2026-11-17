import QtQuick
import QtTest
import Devour
TestCase {
    id: testCase
    name: "DevicesPanelFakeRuntime"
    when: windowShown
    width: 600
    height: 900
    visible: true
    Component { id: panelComponent; DevicesPanel { width: 560 } }
    function init() {
        testDriver.reset()
        testDriver.startLifecycle()
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "clientPolicyBusy", false)
        testDriver.setDevicesFixture(false)
        tryCompare(testDriver.controller.devicesController, "busy", false)
        tryCompare(testDriver.controller.devicesController, "fresh", true)
    }
    function test_selfAndObservedCannotRevoke() {
        const control = testDriver.controller.devicesController
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        verify(panel !== null)
        compare(control.devices.length, 3)
        compare(control.devices[0].name, "<b>Self</b>")
        compare(control.devices[0].canRevoke, false)
        compare(control.devices[2].subscriptionObservation, true)
        compare(control.devices[2].canRevoke, false)
        verify(!control.revoke(control.devices[0].id, true, control.confirmationToken))
        verify(!control.revoke(control.devices[1].id, false, control.confirmationToken))
        verify(!control.revoke(control.devices[1].id, true, "old-account:1"))
        compare(testDriver.deviceMutationCount(), 0)
    }
    function test_unicodeRenameAndAcceptedRevoke() {
        const control = testDriver.controller.devicesController
        const target = control.devices[1].id
        verify(control.rename(target, "e\u0301"))
        tryCompare(control, "busy", false)
        compare(testDriver.lastDeviceName(), "\u00e9")
        compare(control.devices[1].name, "\u00e9")
        verify(control.revoke(target, true, control.confirmationToken))
        tryCompare(control, "busy", false)
        compare(testDriver.deviceMutationCount(), 2)
        compare(control.devices[1].state, "revoked")
        compare(control.message, "The server accepted the sign-out; removing VPN access is not confirmed yet.")
    }
    function test_expiredListCannotMutate() {
        testDriver.setDevicesFixture(true)
        const control = testDriver.controller.devicesController
        tryCompare(control, "busy", false)
        compare(control.fresh, false)
        compare(control.devices[1].canRename, false)
        verify(!control.rename(control.devices[1].id, "Name"))
        verify(!control.revoke(control.devices[1].id, true, control.confirmationToken))
        compare(testDriver.deviceMutationCount(), 0)
    }
}
