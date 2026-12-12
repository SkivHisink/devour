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
    Component {
        id: reorderableController
        QtObject {
            required property var devices
            property bool busy: false
            property bool fresh: true
            property bool pending: false
            property int deviceLimit: 0
            property string message: ""
            property string renamedId: ""
            property string renamedName: ""
            property bool acceptRefresh: true
            property bool acceptRename: true
            property int renameCalls: 0
            signal changed()
            onDevicesChanged: changed()
            function refresh() {
                if (!acceptRefresh) return false
                busy = true
                changed()
                return true
            }
            function rename(id, name) {
                ++renameCalls
                if (!acceptRename) return false
                renamedId = id
                renamedName = name
                busy = true
                changed()
                return true
            }
            function finish(isFresh, rows) {
                fresh = isFresh
                if (rows !== undefined) devices = rows
                busy = false
                changed()
            }
        }
    }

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

    function test_staleRenameSurvivesRefreshAndSubmissionFailures() {
        failOnWarning(/TypeError|ReferenceError|Unable to assign|Binding loop/)
        const fixture = testDriver.controller.devicesController.devices
        const alpha = Object.assign({}, fixture[1], {id: "alpha", name: "Alpha"})
        const beta = Object.assign({}, fixture[1], {id: "beta", name: "Beta"})
        const control = createTemporaryObject(reorderableController, testCase, {devices: [alpha, beta], fresh: false})
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        const row = findChild(panel, "deviceRow_alpha")
        const field = findChild(row, "deviceRenameField")
        const error = findChild(row, "deviceRenameError")
        mouseClick(findChild(row, "deviceRenameButton"))
        tryCompare(field, "activeFocus", true)
        keyClick(Qt.Key_End)
        keyClick(Qt.Key_Backspace)
        compare(field.text, "Alph")
        control.acceptRefresh = false
        keyClick(Qt.Key_Return)
        verify(error.visible)
        compare(panel.pendingAction, null)
        compare(field.text, "Alph")
        control.acceptRefresh = true
        keyClick(Qt.Key_Return)
        verify(control.busy)
        verify(field.visible)
        control.finish(false)
        compare(control.renameCalls, 0)
        compare(panel.pendingAction, null)
        verify(error.visible)
        compare(field.text, "Alph")
        control.acceptRename = false
        keyClick(Qt.Key_Return)
        control.finish(true, [beta, alpha])
        compare(control.renameCalls, 1)
        const refreshedRow = findChild(panel, "deviceRow_alpha")
        const refreshed = findChild(refreshedRow, "deviceRenameField")
        compare(refreshed.text, "Alph")
        verify(refreshed.visible)
        verify(findChild(refreshedRow, "deviceRenameError").visible)
        control.acceptRename = true
        control.fresh = false
        keyClick(Qt.Key_Return)
        control.finish(true)
        compare(control.renamedId, "alpha")
        compare(control.renamedName, "Alph")
        compare(control.renameCalls, 2)
        verify(control.busy)
        verify(refreshed.visible)
        control.finish(true)
        compare(refreshed.text, "Alph")
        verify(refreshed.visible)
        verify(findChild(refreshedRow, "deviceRenameError").visible)
        keyClick(Qt.Key_Return)
        compare(control.renameCalls, 3)
        control.pending = true
        control.finish(true)
        verify(refreshed.visible)
        verify(!findChild(refreshedRow, "deviceRenameSave").enabled)
        control.pending = false
        control.finish(true, [beta, Object.assign({}, alpha, {name: "Alph"})])
        compare(panel.renameDeviceId, "")
        compare(control.renameCalls, 3)
    }

    function test_refreshDoesNotReplayRenameAfterChangingController() {
        const fixture = testDriver.controller.devicesController.devices
        const control = createTemporaryObject(reorderableController, testCase, {devices: fixture, fresh: false})
        const next = createTemporaryObject(reorderableController, testCase, {devices: fixture})
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        const row = findChild(panel, "deviceRow_" + fixture[1].id)
        mouseClick(findChild(row, "deviceRenameButton"))
        tryCompare(findChild(row, "deviceRenameField"), "activeFocus", true)
        keyClick(Qt.Key_Return)
        verify(control.busy)
        panel.controller = next
        control.finish(true)
        next.changed()
        compare(panel.pendingAction, null)
        compare(panel.renameDeviceId, "")
        compare(next.renameCalls, 0)
        compare(control.renameCalls, 0)
    }

    function test_renameChecksNormalizedLengthAndKeepsRejectedText() {
        failOnWarning(/TypeError|ReferenceError|Unable to assign|Binding loop/)
        const control = testDriver.controller.devicesController
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        const row = findChild(panel, "deviceRow_" + control.devices[1].id)
        const editor = findChild(row, "deviceRenameField")
        const save = findChild(row, "deviceRenameSave")
        const error = findChild(row, "deviceRenameError")
        mouseClick(findChild(row, "deviceRenameButton"))
        tryCompare(editor, "activeFocus", true)
        editor.text = "a".repeat(33)
        editor.textEdited()
        verify(!save.enabled)
        verify(error.visible)
        compare(editor.text.length, 33)
        editor.text = "A\u200dB"
        editor.textEdited()
        mouseClick(save)
        compare(testDriver.deviceMutationCount(), 0)
        verify(editor.visible && error.visible)
        compare(editor.text, "A\u200dB")
        editor.text = "\ud83c\udf0f".repeat(33)
        editor.textEdited()
        compare(editor.nameLength, 33)
        verify(!save.enabled)
        editor.text = "e\u0301".repeat(31) + "\ud83c\udf0f"
        editor.textEdited()
        compare(editor.nameLength, 32)
        verify(save.enabled)
        verify(!error.visible)
        mouseClick(save)
        tryCompare(control, "busy", false)
        compare(testDriver.deviceMutationCount(), 1)
        compare(testDriver.lastDeviceName(), "\u00e9".repeat(31) + "\ud83c\udf0f")
        compare(panel.renameDeviceId, "")
    }

    function test_renameDraftFollowsDeviceAfterRefresh() {
        const fixture = testDriver.controller.devicesController.devices
        const alpha = Object.assign({}, fixture[1], {id: "alpha", name: "Alpha"})
        const beta = Object.assign({}, fixture[1], {id: "beta", name: "Beta"})
        const control = createTemporaryObject(reorderableController, testCase, {devices: [alpha, beta]})
        const panel = createTemporaryObject(panelComponent, testCase, {controller: control})
        verify(control !== null && panel !== null)

        const alphaRow = findChild(panel, "deviceRow_alpha")
        verify(alphaRow !== null)
        const renameButton = findChild(alphaRow, "deviceRenameButton")
        const originalField = findChild(alphaRow, "deviceRenameField")
        verify(renameButton !== null && originalField !== null)
        mouseClick(renameButton)
        tryCompare(originalField, "activeFocus", true)
        keyClick(Qt.Key_End)
        keyClick(Qt.Key_Backspace)
        compare(originalField.text, "Alph")
        keyClick(Qt.Key_Left)
        keyClick(Qt.Key_Left)
        compare(originalField.cursorPosition, 2)

        control.devices = [beta, Object.assign({}, alpha, {trafficUsed: "100"})]
        let refreshedField = findChild(findChild(panel, "deviceRow_alpha"), "deviceRenameField")
        const otherField = findChild(findChild(panel, "deviceRow_beta"), "deviceRenameField")
        verify(refreshedField !== null && otherField !== null)
        verify(refreshedField.visible)
        verify(!otherField.visible)
        compare(refreshedField.text, "Alph")
        tryCompare(refreshedField, "activeFocus", true)
        compare(refreshedField.cursorPosition, 2)
        keyClick(Qt.Key_Backspace)
        compare(refreshedField.text, "Aph")
        keyClick(Qt.Key_Right)
        keyClick(Qt.Key_Left, Qt.ShiftModifier)
        compare(refreshedField.selectedText, "p")

        control.devices = [beta, Object.assign({}, alpha, {trafficUsed: "200"})]
        refreshedField = findChild(findChild(panel, "deviceRow_alpha"), "deviceRenameField")
        verify(refreshedField !== null)
        tryCompare(refreshedField, "activeFocus", true)
        compare(refreshedField.cursorPosition, 1)
        compare(refreshedField.selectedText, "p")
        keyClick(Qt.Key_Backspace)
        compare(refreshedField.text, "Ah")
        control.busy = true
        keyClick(Qt.Key_Return)
        compare(control.renamedId, "")
        verify(refreshedField.visible)
        control.busy = false
        keyClick(Qt.Key_Return)
        compare(control.renamedId, "alpha")
        compare(control.renamedName, "Ah")
        verify(refreshedField.visible)
        control.finish(true, [beta, Object.assign({}, alpha, {name: "Ah"})])
        refreshedField = findChild(findChild(panel, "deviceRow_alpha"), "deviceRenameField")
        verify(!refreshedField.visible)

        mouseClick(findChild(findChild(panel, "deviceRow_alpha"), "deviceRenameButton"))
        verify(refreshedField.visible)
        const refreshButton = findChild(panel, "devicesRefreshButton")
        refreshButton.forceActiveFocus()
        control.devices = [alpha, beta]
        verify(refreshButton.activeFocus)
        control.devices = [beta]
        control.devices = [alpha, beta]
        verify(!findChild(findChild(panel, "deviceRow_alpha"), "deviceRenameField").visible)
    }
}
