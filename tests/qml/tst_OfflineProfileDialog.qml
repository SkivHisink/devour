import QtQuick
import QtTest
import Devour

TestCase {
    id: testCase
    name: "OfflineSignedProfileDialog"
    when: windowShown
    width: 640
    height: 800
    visible: true

    QtObject {
        id: controller
        property bool clientLifecycleBusy: false
        property bool clientCanImportProfile: true
        property string clientProfileImportState: "idle"
        property string clientProfileImportError: "none"
        property string clientProfileImportRequest: ""
        property string imported: ""
        property int requestCalls: 0
        function importSignedProfileText(document) { imported = document }
        function importSignedProfileFile(file) { imported = file.toString() }
        function prepareOfflineProfileRequest() { requestCalls += 1 }
    }

    OfflineProfileDialog { id: dialog; applicationController: controller }

    function init() {
        controller.clientLifecycleBusy = false
        controller.clientCanImportProfile = true
        controller.clientProfileImportState = "idle"
        controller.clientProfileImportError = "none"
        controller.clientProfileImportRequest = ""
        controller.imported = ""
        controller.requestCalls = 0
        dialog.pastedText = ""
        dialog.attempted = false
        dialog.requestAttempted = false
    }

    function test_pasteIsExplicitAndBounded() {
        const button = findChild(dialog, "importSignedProfileText")
        verify(button !== null)
        compare(button.enabled, false)
        dialog.pastedText = "{\"signed\":true}\n"
        compare(button.enabled, true)
        button.clicked()
        compare(controller.imported, dialog.pastedText)
        compare(dialog.attempted, true)
        controller.clientLifecycleBusy = true
        compare(button.enabled, false)
        compare(findChild(dialog, "chooseSignedProfileFile").enabled, false)
        controller.clientLifecycleBusy = false
        compare(dialog.maximumBytes, 5 * 1024 * 1024)
        controller.clientCanImportProfile = false
        compare(button.enabled, false)
    }

    function test_failureAndSuccessAreNotConfused() {
        dialog.attempted = true
        controller.clientProfileImportState = "failed"
        controller.clientProfileImportError = "trust_rejected"
        verify(dialog.failureText.length > 0)
        verify(dialog.failureText.includes("signature"))
        controller.clientProfileImportState = "imported"
        compare(dialog.failureText, "")
        verify(findChild(dialog, "signedProfileImportResult").text.includes("verified"))
    }

    function test_requestExportIsSeparateFromImport() {
        dialog.open()
        tryCompare(dialog, "opened", true)
        const button = findChild(dialog, "prepareOfflineProfileRequest")
        button.clicked()
        compare(controller.requestCalls, 1)
        compare(controller.imported, "")
        controller.clientProfileImportRequest = "{\"schema\":1}"
        const requestText = findChild(dialog, "offlineProfileRequestText")
        compare(requestText.text, controller.clientProfileImportRequest)
        tryCompare(requestText, "visible", true)
        controller.clientCanImportProfile = false
        compare(button.enabled, false)
        dialog.close()
    }
}
