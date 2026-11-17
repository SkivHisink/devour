import QtQuick
import QtQuick.Controls.Basic
import QtTest
import Devour

TestCase {
    name: "WindowsUsersPanel"
    when: windowShown
    width: 720
    height: 900
    visible: true
    Component { id: panelComponent; WindowsUsersPanel { width: 560 } }
    function init() { testDriver.configureWindowsUsersFixture(true, false) }
    function panel() {
        return createTemporaryObject(panelComponent, this, {controller:testDriver.windowsUsersTestController})
    }
    function accountIndex(p, displayName) {
        for (let index=0;index<testDriver.windowsUsersTestController.users.length;++index) {
            const label=findChild(p,"windowsUsersName"+index)
            if (label && label.text===displayName) return index
        }
        fail("Missing synthetic local account")
        return -1
    }
    function actionButton(p, displayName, action) {
        return findChild(p,"windowsUsers"+action+"Button"+accountIndex(p,displayName))
    }
    function test_adminListRequiresConsentAndCancelDoesNotApply() {
        const p=panel()
        const name=findChild(p,"windowsUsersName"+accountIndex(p,"<b>Local B</b>"))
        compare(name.text,"<b>Local B</b>")
        compare(name.textFormat,Text.PlainText)
        mouseClick(actionButton(p,"<b>Local B</b>","Allow"))
        const dialog=findChild(p,"windowsUsersConfirmation")
        tryCompare(dialog,"opened",true)
        compare(testDriver.windowsUsersApplyCalls(),0)
        dialog.reject()
        tryCompare(testDriver.windowsUsersTestController,"pendingConfirmation",false)
        compare(testDriver.windowsUsersApplyCalls(),0)
    }
    function test_confirmAppliesExactlyOnceAndRetiredTokenCannotApply() {
        const p=panel()
        mouseClick(actionButton(p,"<b>Local B</b>","Allow"))
        const dialog=findChild(p,"windowsUsersConfirmation")
        tryCompare(dialog,"opened",true)
        const token=dialog.consentToken
        dialog.accept()
        compare(testDriver.windowsUsersApplyCalls(),1)
        verify(!testDriver.windowsUsersTestController.confirm(token))
        compare(testDriver.windowsUsersApplyCalls(),1)
    }
    function test_nonAdminHasNoMutationRows() {
        testDriver.configureWindowsUsersFixture(false,false)
        const p=panel()
        compare(findChild(p,"windowsUsersAllowButton0"),null)
        verify(!testDriver.windowsUsersTestController.requestChange("S-1-5-21-1-2-3-1002",true))
        compare(testDriver.windowsUsersApplyCalls(),0)
    }
    function test_busyOwnerDoesNotBecomeTakeover() {
        testDriver.configureWindowsUsersFixture(true,true)
        const p=panel()
        mouseClick(actionButton(p,"Local A","Remove"))
        const dialog=findChild(p,"windowsUsersConfirmation")
        tryCompare(dialog,"opened",true)
        dialog.accept()
        compare(testDriver.windowsUsersApplyCalls(),1)
        verify(testDriver.windowsUsersTestController.message.indexOf("сеанс")>=0)
        verify(testDriver.windowsUsersTestController.pendingConfirmation)
    }
}
