import QtQuick
import QtQuick.Controls.Basic
import QtTest
import Devour

TestCase {
    id: testCase
    name: "InverseSplitDraft"
    when: windowShown
    width: 440
    height: 1280
    visible: true

    Component {
        id: panelComponent
        Rectangle {
            width: 440
            height: 1280
            color: Theme.background
            InverseSplitDraftPanel {
                objectName: "editor"
                x: 24
                y: 16
                width: parent.width - 48
                draft: splitTest.splitTunnel ? splitTest.splitTunnel.inverseDraft : null
            }
        }
    }
    Component {
        id: pageComponent
        SplitTunnelingPage {
            width: 440
            height: 800
            splitTunnel: splitTest.splitTunnel
            applicationController: QtObject { property bool canDisconnect: true }
        }
    }
    Component {
        id: pendingControllerComponent
        QtObject {
            id: pendingController
            property bool available: true
            property bool mutationPending: true
            property bool enabled: false
            property bool inverseEnabled: true
            property bool applicationsEnabled: false
            property bool inverseRecoveryNeeded: true
            property bool applicationsRecoveryNeeded: true
            property bool applicationRoutingAvailable: true
            property string policyError: ""
            property var entries: []
            property var unresolved: []
            property int addressCount: 1
            property bool resolving: false
            property QtObject inverseDraft: QtObject {
                property bool editable: true
                property bool mutationPending: pendingController.mutationPending
                property bool invalidStoredDraft: false
                property var entries: ["8.8.8.8"]
                signal changed()
            }
            property QtObject applicationDraft: QtObject {
                property bool editable: true
                property bool mutationPending: pendingController.mutationPending
                property bool invalidStoredDraft: false
                property bool routingAvailable: true
                property string mode: "include"
                property var entries: ["C:\\Apps\\browser.exe"]
            }
        }
    }
    property var view
    property var editor
    function init() {
        splitTest.resetFixture()
        verify(splitTest.setLanguage("en"))
        view = createTemporaryObject(panelComponent, testCase)
        verify(view !== null)
        editor = findChild(view, "editor")
        verify(editor !== null)
    }
    function cleanup() { testCase.height = 1280 }
    function control(name) {
        const item = findChild(view, name)
        verify(item !== null, name)
        return item
    }
    function assertInert() {
        compare(splitTest.policyChanges, 0)
        compare(splitTest.dnsCalls, 0)
        verify(splitTest.sitePolicyUnchanged())
        compare(splitTest.splitTunnel.inverseDraft.routingAvailable, false)
        compare(splitTest.splitTunnel.applicationDraft.routingAvailable, true)
    }
    function add(value) {
        control("inverseSplitDestinationField").text = value
        wait(0)
        mouseClick(control("inverseSplitAddButton"))
    }
    function preview(value, expected) {
        control("inverseSplitPreviewField").text = value
        wait(0)
        mouseClick(control("inverseSplitPreviewButton"))
        compare(editor.previewResult, expected, value)
        verify(control("inverseSplitPreviewResult").visible)
    }
    function test_saveReloadPreviewAndRemoveAreInert() {
        verify(control("inverseSplitInactiveNotice").text.indexOf("does not change traffic") >= 0)
        add("https://EXAMPLE.com/path")
        add("8.8.8.9/24")
        add("2001:db8::1/32")
        compare(splitTest.splitTunnel.inverseDraft.entries.join(","), "example.com,8.8.8.0/24,2001:db8::/32")
        preview("www.example.com", "vpn")
        preview("notexample.com", "direct")
        preview("8.8.8.8", "vpn")
        preview("8.8.4.4", "direct")
        preview("2001:db8::99", "vpn")
        preview("2001:db9::1", "direct")
        assertInert()
        splitTest.reload()
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 3)
        compare(editor.previewResult, "")
        preview("example.com", "vpn")
        // Reload recreates repeater delegates; wait for their layout before
        // a coordinate click so an outgoing delegate cannot be hit instead.
        wait(50)
        mouseClick(control("inverseSplitRemove0"))
        compare(splitTest.splitTunnel.inverseDraft.entries.join(","), "8.8.8.0/24,2001:db8::/32")
        compare(editor.previewResult, "")
        preview("example.com", "direct")
        assertInert()
    }
    function test_invalidInputDuplicatesAndPreviewDoNotSelectTraffic() {
        add("8.8.8.8/33")
        compare(editor.errorCode, "invalid")
        compare(control("inverseSplitDestinationField").text, "8.8.8.8/33")
        verify(control("inverseSplitError").visible)
        add("example.com")
        add("EXAMPLE.COM")
        compare(editor.errorCode, "duplicate")
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 1)
        preview("8.8.8.0/24", "invalid")
        verify(control("inverseSplitPreviewResult").text.indexOf("not a network") >= 0)
        assertInert()
    }
    function test_emptyDraftAndEnterKeyAndStalePreview() {
        preview("example.com", "direct")
        control("inverseSplitDestinationField").text = "example.com"
        control("inverseSplitDestinationField").forceActiveFocus()
        keyClick(Qt.Key_Return)
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 1)
        compare(editor.previewResult, "")
        control("inverseSplitPreviewField").forceActiveFocus()
        keyClick(Qt.Key_Return)
        compare(editor.previewResult, "vpn")
        control("inverseSplitPreviewField").text = "other.example"
        compare(editor.previewResult, "")
        mouseClick(control("inverseSplitClearButton"))
        splitTest.reload()
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 0)
        preview("example.com", "direct")
        assertInert()
    }
    function test_badSavedDraftRequiresExplicitClear() {
        splitTest.resetFixture(false, true)
        verify(control("inverseSplitInvalidNotice").visible)
        compare(control("inverseSplitDestinationField").enabled, false)
        compare(control("inverseSplitPreviewButton").enabled, false)
        verify(control("inverseSplitClearButton").enabled)
        mouseClick(control("inverseSplitClearButton"))
        compare(splitTest.splitTunnel.inverseDraft.invalidStoredDraft, false)
        add("example.com")
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 1)
        assertInert()
    }
    function test_missingModelKeepsTheEditorDisabled() {
        editor.draft = null
        compare(control("inverseSplitDestinationField").enabled, false)
        compare(control("inverseSplitPreviewButton").enabled, false)
        compare(control("inverseSplitClearButton").enabled, false)
        verify(control("inverseSplitInactiveNotice").visible)
        editor.draft = undefined
        compare(control("inverseSplitDestinationField").enabled, false)
        compare(control("inverseSplitPreviewButton").enabled, false)
        assertInert()
    }
    function test_pendingPolicyDisablesEverySplitEditor() {
        const pending = createTemporaryObject(pendingControllerComponent, testCase)
        verify(pending !== null)
        editor.draft = pending.inverseDraft
        wait(0)
        compare(control("inverseSplitDestinationField").enabled, false)
        compare(control("inverseSplitRemove0").enabled, false)
        compare(control("inverseSplitClearButton").enabled, false)
        const page = createTemporaryObject(pageComponent, testCase, { splitTunnel: pending })
        verify(page !== null)
        wait(0)
        verify(page.editingInverse)
        for (const name of ["splitTunnelExclusionChoice", "splitTunnelInverseChoice", "splitTunnelToggle",
                            "splitTunnelReleaseInverseButton", "splitTunnelSiteField", "splitTunnelRemove0",
                            "applicationSplitDraftMode", "applicationSplitToggle", "applicationSplitReleaseButton",
                            "applicationSplitPathField", "applicationSplitRemove0", "applicationSplitClearButton"]) {
            const item = findChild(page, name)
            verify(item !== null, name)
            compare(item.enabled, false, name)
        }
        pending.mutationPending = false
        wait(0)
        compare(control("inverseSplitDestinationField").enabled, true)
        compare(control("inverseSplitRemove0").enabled, true)
        compare(control("inverseSplitClearButton").enabled, true)
        compare(findChild(page, "splitTunnelToggle").enabled, true)
        compare(findChild(page, "applicationSplitToggle").enabled, true)
        // The mode choice uses the app's ring, not the Basic style's black disc.
        mouseMove(testCase, 1, 1)
        wait(Theme.durationFast * 3)
        const chosenRing = findChild(findChild(page, "splitTunnelInverseChoice"), "radioRing")
        const otherRing = findChild(findChild(page, "splitTunnelExclusionChoice"), "radioRing")
        verify(chosenRing !== null && otherRing !== null, "themed mode rings")
        verify(Qt.colorEqual(chosenRing.border.color, Theme.primary))
        verify(findChild(chosenRing, "radioDot").visible)
        verify(Qt.colorEqual(otherRing.border.color, Theme.outlineStrong))
        verify(Qt.colorEqual(otherRing.color, Theme.surface))
        verify(!findChild(otherRing, "radioDot").visible)
        assertInert()
    }
    function test_clearDraftsClearsBothAndPreservesActivePolicy() {
        add("example.com")
        compare(splitTest.splitTunnel.applicationDraft.addExecutable("C:\\Apps\\browser.exe"), "")
        compare(splitTest.splitTunnel.applicationDraft.setMode("include"), "")
        verify(splitTest.clearDrafts())
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 0)
        compare(splitTest.splitTunnel.applicationDraft.mode, "exclude")
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 0)
        splitTest.reload()
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 0)
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 0)
        assertInert()
    }
    function test_failedResetAndSavePreserveBothLists() {
        add("example.com")
        compare(splitTest.splitTunnel.applicationDraft.addExecutable("C:\\Apps\\browser.exe"), "")
        verify(splitTest.failedResetPreservesBothLists())
        splitTest.blockStorage()
        add("other.example")
        compare(editor.errorCode, "storage")
        compare(splitTest.clearDrafts(), false)
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 1)
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 1)
        splitTest.restoreStorage()
        splitTest.reload()
        compare(splitTest.splitTunnel.inverseDraft.entries[0], "example.com")
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 1)
        assertInert()
    }
    function test_pageHidesPreparationPanelsAndFullResetClearsThem() {
        add("example.com")
        compare(splitTest.splitTunnel.applicationDraft.addExecutable("C:\\Apps\\browser.exe"), "")
        const page = createTemporaryObject(pageComponent, testCase)
        verify(page !== null)
        const panel = findChild(page, "inverseSplitDraftPanel")
        compare(panel, null)
        verify(findChild(page, "applicationSplitDraftPanel") !== null)
        verify(splitTest.resetAll())
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 0)
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 0)
        compare(splitTest.splitTunnel.enabled, false)
        splitTest.reload()
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 0)
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 0)
    }

    function revealPageControl(page, name) {
        wait(30)
        const item = findChild(page, name)
        verify(item !== null, name)
        let ancestor = item.parent
        while (ancestor && typeof ancestor.contentY !== "number") ancestor = ancestor.parent
        verify(ancestor !== null)
        ancestor.contentY = Math.max(0, Math.min(ancestor.contentHeight - ancestor.height,
            item.mapToItem(ancestor.contentItem, 0, 0).y - 30))
        wait(30)
        return item
    }
    function chooseInverse(page) {
        mouseClick(revealPageControl(page, "splitTunnelInverseChoice"))
        verify(page.editingInverse)
    }
    function test_livePageSurvivesControllerReplacement() {
        failOnWarning(/TypeError|ReferenceError|Unable to assign|Binding loop/)
        const page = createTemporaryObject(pageComponent, testCase)
        verify(page !== null)
        const toggle = findChild(page, "splitTunnelToggle")
        verify(toggle.checked)
        page.splitTunnel = null
        verify(!page.available)
        verify(!toggle.checked)
        compare(page.visibleEntries.length, 0)
        compare(page.unresolved.length, 0)
        compare(findChild(page, "splitTunnelStatus").text, "")
        page.splitTunnel = splitTest.splitTunnel
        verify(page.available)
        verify(toggle.checked)
        compare(page.visibleEntries.length, 1)
    }
    function test_livePageRejectsConflictsAndPublishesOnlyAfterEnable() {
        failOnWarning(/TypeError|ReferenceError|Unable to assign|Binding loop/)
        const page = createTemporaryObject(pageComponent, testCase)
        verify(page !== null)
        chooseInverse(page)
        const input = revealPageControl(page, "splitTunnelSiteField")
        input.text = "example.com"
        mouseClick(revealPageControl(page, "splitTunnelAddButton"))
        input.text = "8.8.8.0/24"
        mouseClick(revealPageControl(page, "splitTunnelAddButton"))
        input.text = "2001:db8::/32"
        mouseClick(revealPageControl(page, "splitTunnelAddButton"))
        compare(splitTest.policyChanges, 0)
        mouseClick(revealPageControl(page, "splitTunnelToggle"))
        compare(page.actionError, "conflict")
        compare(splitTest.splitTunnel.inverseEnabled, false)
        verify(findChild(page, "splitTunnelPolicyError").text.indexOf("opposite site or application mode") >= 0)
        verify(splitTest.sitePolicyUnchanged())
        mouseClick(revealPageControl(page, "splitTunnelExclusionChoice"))
        mouseClick(revealPageControl(page, "splitTunnelToggle"))
        compare(splitTest.splitTunnel.enabled, false)
        chooseInverse(page)
        mouseClick(revealPageControl(page, "splitTunnelToggle"))
        compare(page.actionError, "")
        compare(splitTest.splitTunnel.inverseEnabled, true)
        verify(splitTest.inversePolicyMatches(["example.com"], 1, 1))
        compare(splitTest.dnsCalls, 0)
        splitTest.reload()
        compare(splitTest.splitTunnel.inverseEnabled, true)
        verify(page.editingInverse)
        verify(findChild(page, "splitTunnelToggle").checked)
        compare(page.visibleEntries.length, 3)
        verify(splitTest.inversePolicyMatches(["example.com"], 1, 1))
        compare(splitTest.dnsCalls, 0)
        verify(findChild(page, "applicationSplitDraftPanel") !== null)
    }
    function test_livePageShowsOldAgentRefusalAndKeepsList() {
        const page = createTemporaryObject(pageComponent, testCase)
        verify(page !== null)
        compare(splitTest.splitTunnel.requestExclusionsEnabled(false), "")
        chooseInverse(page)
        revealPageControl(page, "splitTunnelSiteField").text = "example.com"
        mouseClick(revealPageControl(page, "splitTunnelAddButton"))
        splitTest.rejectInverseAdmission(true)
        mouseClick(revealPageControl(page, "splitTunnelToggle"))
        compare(page.actionError, "capability")
        compare(splitTest.splitTunnel.inverseEnabled, false)
        compare(splitTest.splitTunnel.inverseDraft.entries.join(","), "example.com")
        verify(findChild(page, "splitTunnelPolicyError").text.indexOf("Update the VPN service") >= 0)
        compare(splitTest.dnsCalls, 0)
    }
    function test_livePageCanReleaseFailedAdmissionWithoutEnabledPreference() {
        const page = createTemporaryObject(pageComponent, testCase)
        verify(page !== null)
        compare(splitTest.splitTunnel.requestExclusionsEnabled(false), "")
        chooseInverse(page)
        revealPageControl(page, "splitTunnelSiteField").text = "example.com"
        mouseClick(revealPageControl(page, "splitTunnelAddButton"))
        splitTest.setInverseAdmissionError("admission")
        mouseClick(revealPageControl(page, "splitTunnelToggle"))
        compare(splitTest.splitTunnel.inverseEnabled, false)
        verify(splitTest.splitTunnel.inverseRecoveryNeeded)
        const release = revealPageControl(page, "splitTunnelReleaseInverseButton")
        verify(release.visible)
        mouseClick(release)
        compare(page.actionError, "")
        compare(splitTest.splitTunnel.inverseRecoveryNeeded, false)
        compare(splitTest.splitTunnel.inverseDraft.entries.join(","), "example.com")
        compare(splitTest.dnsCalls, 0)
    }
    function test_livePageTranslationsFitFixedWindow_data() {
        return ["ru", "en", "de", "fr", "hi", "zh", "es"].map(function(code) { return { tag: code, language: code } })
    }
    function test_livePageTranslationsFitFixedWindow(data) {
        verify(splitTest.setLanguage(data.language))
        const page = createTemporaryObject(pageComponent, testCase)
        verify(page !== null)
        view.visible = false
        chooseInverse(page)
        compare(splitTest.splitTunnel.requestExclusionsEnabled(false), "")
        revealPageControl(page, "splitTunnelSiteField").text = "example.com"
        mouseClick(revealPageControl(page, "splitTunnelAddButton"))
        mouseClick(revealPageControl(page, "splitTunnelToggle"))
        compare(splitTest.splitTunnel.inverseEnabled, true)
        const notice = findChild(page, "splitTunnelInverseNotice")
        if (data.language !== "en") verify(notice.text.indexOf("Domains include subdomains") < 0)
        verify(notice.height >= notice.contentHeight)
        for (const name of ["splitTunnelInverseChoice", "splitTunnelToggle", "splitTunnelSiteField", "splitTunnelAddButton"]) {
            const item = revealPageControl(page, name)
            const position = item.mapToItem(page, 0, 0)
            verify(position.x >= -1 && position.x + item.width <= page.width + 1, name)
            verify(position.y >= -1 && position.y + item.height <= page.height + 1, name)
        }
        revealPageControl(page, "splitTunnelInverseChoice")
        wait(200)
        verify(splitTest.saveScreenshot(page, "inverse-active-" + data.language + ".png"))
        compare(splitTest.dnsCalls, 0)
        testCase.height = 1280
    }
    function test_translationsAndNarrowLayout_data() {
        return ["ru", "en", "de", "fr", "hi", "zh", "es"].map(function(code) { return { tag: code, language: code } })
    }
    function test_translationsAndNarrowLayout(data) {
        verify(splitTest.setLanguage(data.language))
        add("example.com")
        preview("www.example.com", "vpn")
        wait(50)
        verify(editor.height <= view.height - editor.y)
        const notice = control("inverseSplitInactiveNotice")
        if (data.language !== "en") verify(notice.text.indexOf("Inverse routing is not available") < 0)
        verify(notice.height >= notice.contentHeight)
        for (const name of ["inverseSplitAddButton", "inverseSplitPreviewButton", "inverseSplitPreviewResult"]) {
            const item = control(name)
            const position = item.mapToItem(editor, 0, 0)
            verify(position.x >= -1 && position.x + item.width <= editor.width + 1)
            verify(position.y >= 0 && position.y + item.height <= editor.height + 1)
        }
        verify(splitTest.saveScreenshot(view, "inverse-draft-" + data.language + ".png"))
        assertInert()
    }
}
