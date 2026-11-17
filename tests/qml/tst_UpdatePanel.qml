import QtQuick
import QtQuick.Controls.Basic
import QtTest
import "../../qml/components"

TestCase {
    id: testCase
    name: "UpdatePanel"
    when: windowShown
    visible: true
    width: 780; height: 800
    Component { id: component; UpdatePanel { width: 740 } }
    function init() { tryCompare(testDriver.updateTestController, "busy", false); }
    function test_unsupportedCannotDownloadOrInstall() {
        verify(testDriver.configureUpdateFixture("UnsupportedContract", false, false))
        const panel = createTemporaryObject(component, testCase, {controller: testDriver.updateTestController})
        verify(panel !== null)
        compare(findChild(panel, "updateDownloadButton").enabled, false)
        compare(findChild(panel, "updateInstallButton").enabled, false)
        verify(findChild(panel, "updateTrustExplanation").text.indexOf("SmartScreen") >= 0)
        compare(findChild(panel, "updateTrustExplanation").textFormat, Text.PlainText)
    }
    function test_explicitDownloadThenFreshInstallConsent() {
        verify(testDriver.configureUpdateFixture("Available", true, true))
        const controller = testDriver.updateTestController
        const panel = createTemporaryObject(component, testCase, {controller: controller})
        const install = findChild(panel, "updateInstallButton")
        const consent = findChild(panel, "updateInstallConsent")
        compare(install.enabled, false)
        compare(findChild(panel, "updateNotes").textFormat, Text.PlainText)
        verify(findChild(panel, "updateNotes").text.indexOf("<img") >= 0)
        verify(controller.download())
        tryCompare(controller, "busy", false)
        compare(controller.phase, "AwaitingConsent")
        compare(testDriver.updateInstallCalls(), 0)
        compare(install.enabled, false)
        mouseClick(consent)
        compare(consent.checked, true)
        compare(install.enabled, true)
        testDriver.cancelUpdateUacFixture()
        mouseClick(install)
        tryCompare(controller, "busy", false)
        compare(controller.phase, "AwaitingConsent")
        compare(testDriver.updateInstallCalls(), 1)
        compare(panel.installConsent, false)
        compare(install.enabled, false)
    }
    function test_unverifiedAndMissingPinsFailClosed() {
        verify(testDriver.configureUpdateFixture("Available", false, false))
        compare(testDriver.updateTestController.downloadAllowed, false)
        verify(testDriver.configureUpdateFixture("AwaitingConsent", true, false))
        compare(testDriver.updateTestController.installAllowed, false)
        verify(!testDriver.updateTestController.confirmInstall(true, testDriver.updateTestController.consentToken))
        compare(testDriver.updateInstallCalls(), 0)
    }
}
