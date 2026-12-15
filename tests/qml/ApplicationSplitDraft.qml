import QtQuick
import QtQuick.Controls.Basic
import QtTest
import Devour

TestCase {
    id: testCase
    name: "ApplicationSplitDraft"
    when: windowShown
    width: 440
    height: 1300
    visible: true

    Component {
        id: panelComponent
        Rectangle {
            width: 440
            height: 1300
            color: Theme.background
            ApplicationSplitDraftPanel {
                id: editor
                objectName: "editor"
                x: 24
                y: 16
                width: parent.width - 48
                draft: splitTest.splitTunnel.applicationDraft
                controller: splitTest.splitTunnel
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

    QtObject {
        id: inertUpdate
        property string version: ""
        property bool busy: false
        property string notes: ""
        property string signatureExplanation: ""
        property string errorMessage: ""
        property real progress: 0
        property bool downloadAllowed: false
        property bool retryAllowed: false
        property bool installAllowed: false
        property string consentToken: ""
        signal changed()
    }

    QtObject {
        id: inertController
        property var protectionController: null
        property var devicesController: null
        property var updateController: inertUpdate
        property string clientLifecycleState: "unenrolled"
        property bool clientProfileReady: false
        property bool canDisconnect: false
        property bool clientLifecycleBusy: false
        property bool clientCanDeactivate: true
        property string diagnosticsState: "not_enabled"
        property int deactivations: 0
        property bool applicationResetBusy: false
        property string applicationResetError: ""
        signal applicationResetChanged()
        function deactivateClient() { ++deactivations }
        function resetApplicationData(drafts, preferences) {
            applicationResetBusy = true
            applicationResetError = ""
            applicationResetChanged()
            if (drafts && !drafts.clearDrafts()) {
                applicationResetError = "split_drafts"
            } else {
                if (preferences) preferences.reset()
                ++deactivations
            }
            applicationResetBusy = false
            applicationResetChanged()
            return true
        }
    }

    QtObject {
        id: inertPreferences
        property bool launchAtSignInAvailable: false
        property bool launchAtSignIn: false
        property bool connectOnStart: false
        property bool startInTray: false
        property bool diagnosticsEnabled: false
        property string diagnosticsFolder: ""
        property string language: "en"
        property int resets: 0
        function reset() { ++resets }
    }

    Component {
        id: rootSettingsPageComponent
        SettingsPage {
            width: 440
            height: 800
            applicationController: inertController
            routeSettings: RouteSettings {}
            splitTunnel: splitTest.splitTunnel
        }
    }

    Component {
        id: settingsPageComponent
        ApplicationSettingsPage {
            width: 440
            height: 800
            applicationController: inertController
            preferences: inertPreferences
            splitDrafts: splitTest.splitTunnel
        }
    }

    property var view
    property var editor
    function init() {
        splitTest.resetFixture()
        inertPreferences.resets = 0
        inertController.deactivations = 0
        inertController.applicationResetBusy = false
        inertController.applicationResetError = ""
        verify(splitTest.setLanguage("en"))
        view = createTemporaryObject(panelComponent, testCase)
        verify(view !== null)
        editor = findChild(view, "editor")
        verify(editor !== null)
    }

    function control(name) {
        const result = findChild(view, name)
        verify(result !== null, name)
        return result
    }

    function assertInert() {
        compare(splitTest.policyChanges, 0)
        compare(splitTest.dnsCalls, 0)
        verify(splitTest.sitePolicyUnchanged())
        compare(splitTest.splitTunnel.applicationDraft.routingAvailable, true)
    }

    function addPath(path) {
        const input = control("applicationSplitPathField")
        input.text = path
        wait(0)
        mouseClick(control("applicationSplitAddButton"))
    }

    function test_saveModesReloadRemoveWithoutAffectingVpn() {
        verify(control("applicationSplitRoutingNotice").visible)
        verify(control("applicationSplitRoutingNotice").text.indexOf("Xray") >= 0)
        addPath("c:/Apps/Browser/browser.exe")
        compare(splitTest.splitTunnel.applicationDraft.entries[0], "C:\\Apps\\Browser\\browser.exe")
        compare(control("applicationSplitPathField").text, "")
        const mode = control("applicationSplitDraftMode")
        mode.forceActiveFocus()
        keyClick(Qt.Key_Down)
        compare(splitTest.splitTunnel.applicationDraft.mode, "include")
        assertInert()
        splitTest.reload()
        compare(splitTest.splitTunnel.applicationDraft.mode, "include")
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 1)
        assertInert()
        mouseClick(control("applicationSplitRemove0"))
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 0)
        mouseClick(control("applicationSplitClearButton"))
        compare(splitTest.splitTunnel.applicationDraft.mode, "exclude")
        assertInert()
    }

    function test_realToggleAdmitsPolicyAndUnsupportedProtocolCanBeReleased() {
        addPath("C:\\Apps\\browser.exe")
        mouseClick(control("applicationSplitToggle"))
        compare(splitTest.splitTunnel.applicationsEnabled, true)
        verify(splitTest.policyChanges > 0)
        editor.connected = true
        verify(control("applicationSplitDisconnectNotice").visible)
        compare(control("applicationSplitPathField").enabled, false)
        compare(control("applicationSplitDraftMode").enabled, false)
        compare(control("applicationSplitRemove0").enabled, false)
        compare(control("applicationSplitClearButton").enabled, false)
        editor.connected = false
        splitTest.setApplicationProtocol("wireguard")
        compare(splitTest.splitTunnel.applicationRoutingAvailable, false)
        verify(control("applicationSplitToggle").enabled)
        verify(control("applicationSplitRoutingNotice").text.indexOf("unavailable") >= 0)
        mouseClick(control("applicationSplitToggle"))
        compare(splitTest.splitTunnel.applicationsEnabled, false)
        compare(control("applicationSplitToggle").enabled, false)
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 1)
    }

    function test_unavailableApplicationShowsItsWarningAndKeepsTheSavedRow() {
        const path = splitTest.missingExecutable()
        addPath(path)
        compare(splitTest.splitTunnel.applicationDraft.entries[0], path)
        verify(control("applicationSplitUnavailable0").visible)
        compare(control("applicationSplitUnavailable0").text, "Executable unavailable. This application is skipped.")
        verify(control("applicationSplitRemove0").enabled)
        assertInert()
    }

    function test_liveCapabilityUnlocksExecutableEditsWhileConnected() {
        addPath("C:\\Apps\\browser.exe")
        mouseClick(control("applicationSplitToggle"))
        const before = splitTest.policyChanges
        editor.connected = true
        verify(editor.listLocked)
        splitTest.advertiseLiveApplicationPolicy()
        verify(!editor.listLocked)
        compare(control("applicationSplitDisconnectNotice").text,
                "Changes to the application list apply immediately.")
        verify(control("applicationSplitPathField").enabled)
        verify(control("applicationSplitRunningButton").enabled)
        verify(!control("applicationSplitDraftMode").enabled)
        addPath("C:\\Apps\\second.exe")
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 2)
        mouseClick(control("applicationSplitRemove0"))
        compare(splitTest.splitTunnel.applicationDraft.entries[0], "C:\\Apps\\second.exe")
        compare(splitTest.policyChanges, before)
    }

    function test_settingsSummaryAndEmptySitesReflectApplicationUnion() {
        const settings = createTemporaryObject(rootSettingsPageComponent, testCase)
        verify(settings !== null)
        const summary = findChild(settings, "splitTunnelSettingsRow")
        verify(summary !== null)
        compare(splitTest.splitTunnel.requestExclusionsEnabled(false), "")
        compare(summary.value, "Off")
        compare(splitTest.splitTunnel.requestInverseEnabled(true), "")
        compare(summary.value, "On: VPN-only sites")
        compare(splitTest.splitTunnel.applicationDraft.addExecutable("C:\\Apps\\browser.exe"), "")
        compare(splitTest.splitTunnel.applicationDraft.setMode("include"), "")
        compare(splitTest.splitTunnel.requestApplicationsEnabled(true), "")
        compare(summary.value, "On: sites and applications")
        const page = createTemporaryObject(pageComponent, testCase)
        verify(page !== null)
        verify(findChild(page, "splitTunnelStatus").text.indexOf("Selected applications still use the VPN") >= 0)
        verify(findChild(page, "splitTunnelStatus").text.indexOf("all traffic directly") < 0)
        compare(splitTest.splitTunnel.requestInverseEnabled(false), "")
        compare(summary.value, "On: application routing")
    }

    function test_rejectedPathsAndDuplicatesStayVisibleForCorrection() {
        const hint = control("applicationSplitPathHint").text
        verify(hint.indexOf("Browse") >= 0)
        verify(hint.indexOf("running programs") >= 0)
        verify(hint.indexOf("full .exe path") >= 0)
        verify(hint.indexOf("helper programs separately") >= 0)
        addPath("browser.exe --proxy")
        compare(editor.errorCode, "invalid")
        compare(control("applicationSplitPathField").text, "browser.exe --proxy")
        verify(control("applicationSplitError").visible)
        addPath("C:\\Apps\\browser.exe")
        addPath("c:/apps/BROWSER.EXE")
        compare(editor.errorCode, "duplicate")
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 1)
        assertInert()
    }

    function test_runningProgramsDialogAddsAndMarksChoices() {
        verify(control("applicationSplitBrowseButton").enabled)
        verify(control("applicationSplitRunningButton").enabled)
        mouseClick(control("applicationSplitRunningButton"))
        const dialog = control("applicationSplitRunningDialog")
        tryCompare(dialog, "opened", true)
        dialog.choices = [
            { name: "alpha.exe", path: "D:\\Games\\alpha.exe" },
            { name: "zeta.exe", path: "C:\\Program Files\\Zeta\\zeta.exe" }
        ]
        const list = findChild(dialog.contentItem, "applicationSplitRunningList")
        verify(list !== null)
        tryCompare(list, "count", 2)
        dialog.filter = "zeta"
        tryCompare(list, "count", 1)
        dialog.filter = ""
        tryCompare(list, "count", 2)
        wait(50)
        const add = findChild(list, "applicationSplitRunningAdd0")
        verify(add !== null)
        compare(add.text, "Add")
        const bar = list.ScrollBar.vertical
        verify(bar !== null)
        verify(add.mapToItem(list, add.width, 0).x <= bar.x, "the scroll bar covers the Add button")
        mouseClick(add)
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 1)
        compare(splitTest.splitTunnel.applicationDraft.entries[0], "D:\\Games\\alpha.exe")
        tryCompare(add, "text", "Added")
        compare(add.enabled, false)
        dialog.choices = []
        verify(findChild(dialog.contentItem, "applicationSplitRunningEmpty").visible)
        dialog.close()
        tryCompare(dialog, "opened", false)
        assertInert()
    }

    function test_directionChoiceOpensWithMouseOnPage() {
        const page = createTemporaryObject(pageComponent, testCase)
        verify(page !== null)
        const combo = revealSettingsControl(page, "applicationSplitDraftMode")
        verify(combo.enabled)
        mouseClick(combo)
        tryCompare(combo.popup, "opened", true)
        wait(400)
        verify(combo.popup.opened, "the direction list closed by itself")
        // Connected sessions restate the protocol on every connection
        // update; an unchanged protocol must not close the open list.
        splitTest.setApplicationProtocol("xray_client")
        wait(50)
        verify(combo.popup.opened, "a connection update closed the direction list")
        const list = combo.popup.contentItem
        tryCompare(list, "count", 2)
        const option = list.itemAtIndex(1)
        verify(option !== null)
        mouseClick(option)
        tryCompare(combo.popup, "visible", false)
        compare(splitTest.splitTunnel.applicationDraft.mode, "include")
        assertInert()
    }

    function test_enterAndClearOnlyChangeDraft() {
        const input = control("applicationSplitPathField")
        input.text = "C:\\Приложения\\Браузер.exe"
        input.forceActiveFocus()
        keyClick(Qt.Key_Return)
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 1)
        mouseClick(control("applicationSplitClearButton"))
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 0)
        splitTest.reload()
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 0)
        assertInert()
    }

    function test_badSavedDraftNeedsExplicitClear() {
        splitTest.resetFixture(true)
        verify(control("applicationSplitInvalidNotice").visible)
        compare(control("applicationSplitPathField").enabled, false)
        compare(control("applicationSplitDraftMode").enabled, false)
        verify(control("applicationSplitClearButton").enabled)
        mouseClick(control("applicationSplitClearButton"))
        compare(splitTest.splitTunnel.applicationDraft.invalidStoredDraft, false)
        verify(control("applicationSplitPathField").enabled)
        assertInert()
    }

    function test_pageExposesApplicationPolicyAndControllerResetClearsIt() {
        addPath("C:\\Apps\\browser.exe")
        const page = createTemporaryObject(pageComponent, testCase)
        verify(page !== null)
        const panel = findChild(page, "applicationSplitDraftPanel")
        verify(panel !== null)
        verify(splitTest.resetAll())
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 0)
        compare(splitTest.splitTunnel.entries.length, 0)
        compare(splitTest.splitTunnel.enabled, false)
        splitTest.reload()
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 0)
    }

    function test_failedResetPreservesDraftAndActiveSitePolicy() {
        addPath("C:\\Apps\\browser.exe")
        verify(splitTest.failedResetPreservesBothLists())
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 1)
        assertInert()
    }

    function revealSettingsControl(page, name) {
        wait(50)
        const button = findChild(page, name)
        verify(button !== null)
        let ancestor = button.parent
        while (ancestor && typeof ancestor.contentY !== "number") ancestor = ancestor.parent
        verify(ancestor !== null)
        ancestor.contentY = Math.max(0, Math.min(ancestor.contentHeight - ancestor.height,
            button.mapToItem(ancestor.contentItem, 0, 0).y - 30))
        wait(50)
        const position = button.mapToItem(testCase, 0, 0)
        verify(position.x >= -1 && position.x + button.width <= page.width + 1)
        verify(position.y >= 0 && position.y + button.height <= page.height)
        return button
    }

    function clickSettingsControl(page, name) {
        mouseClick(revealSettingsControl(page, name))
    }

    function test_settingsResetClearsDraftWithoutPublishingSitePolicy() {
        compare(splitTest.splitTunnel.inverseDraft.addEntry("example.com"), "")
        addPath("C:\\Apps\\browser.exe")
        const page = createTemporaryObject(settingsPageComponent, testCase)
        verify(page !== null)
        clickSettingsControl(page, "resetApplicationRow")
        verify(page.confirmReset)
        clickSettingsControl(page, "confirmResetButton")
        compare(page.confirmReset, false)
        compare(page.applicationDraftResetFailed, false)
        compare(inertPreferences.resets, 1)
        compare(inertController.deactivations, 1)
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 0)
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 0)
        splitTest.reload()
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 0)
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 0)
        assertInert()
    }

    function test_settingsResetStorageFailureStopsThenCanRetry() {
        compare(splitTest.splitTunnel.inverseDraft.addEntry("example.com"), "")
        verify(splitTest.setLanguage("ru"))
        addPath("C:\\Apps\\browser.exe")
        const page = createTemporaryObject(settingsPageComponent, testCase)
        verify(page !== null)
        splitTest.blockStorage()
        clickSettingsControl(page, "resetApplicationRow")
        clickSettingsControl(page, "confirmResetButton")
        verify(page.confirmReset)
        const resetError = findChild(page, "applicationDraftResetError")
        verify(resetError.visible)
        verify(resetError.text.indexOf("Не удалось очистить") >= 0)
        wait(50)
        let scroll = resetError.parent
        while (scroll && typeof scroll.contentY !== "number") scroll = scroll.parent
        verify(scroll !== null)
        scroll.contentY = Math.max(0, scroll.contentHeight - scroll.height)
        wait(50)
        verify(splitTest.saveScreenshot(page, "settings-reset-error-ru.png"))
        compare(inertPreferences.resets, 0)
        compare(inertController.deactivations, 0)
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 1)
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 1)
        assertInert()
        splitTest.restoreStorage()
        clickSettingsControl(page, "confirmResetButton")
        compare(page.applicationDraftResetFailed, false)
        compare(inertPreferences.resets, 1)
        compare(inertController.deactivations, 1)
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 0)
        splitTest.reload()
        compare(splitTest.splitTunnel.inverseDraft.entries.length, 0)
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 0)
        assertInert()
    }

    function test_settingsResetConfirmationLayout() {
        verify(splitTest.setLanguage("ru"))
        const page = createTemporaryObject(settingsPageComponent, testCase)
        verify(page !== null)
        clickSettingsControl(page, "resetApplicationRow")
        revealSettingsControl(page, "confirmResetButton")
        verify(splitTest.saveScreenshot(page, "settings-reset-confirm-ru.png"))
        compare(inertPreferences.resets, 0)
        compare(inertController.deactivations, 0)
        assertInert()
    }

    function test_translationsAndNarrowLayout_data() {
        return ["ru", "en", "de", "fr", "hi", "zh", "es"].map(function(code) { return { tag: code, language: code } })
    }

    function test_translationsAndNarrowLayout(data) {
        verify(splitTest.setLanguage(data.language))
        addPath("C:\\Приложения\\Очень длинное название браузера\\browser.exe")
        compare(splitTest.splitTunnel.applicationDraft.entries.length, 1)
        wait(50)
        verify(editor.height <= view.height - editor.y)
        const notice = control("applicationSplitRoutingNotice")
        if (data.language !== "en") verify(notice.text.indexOf("Exact executable paths") < 0)
        verify(notice.height >= notice.contentHeight)
        const input = control("applicationSplitPathField")
        verify(input.x >= 0 && input.x + input.width <= editor.width + 1)
        const combo = control("applicationSplitDraftMode")
        verify(combo.height >= combo.contentItem.implicitHeight)
        verify(splitTest.saveScreenshot(view, "applications-" + data.language + ".png"))
        const page = createTemporaryObject(pageComponent, testCase)
        verify(page !== null)
        compare(page.width, 440)
        compare(page.height, 800)
        for (const name of ["applicationSplitDraftMode", "applicationSplitToggle",
                            "applicationSplitBrowseButton", "applicationSplitRunningButton",
                            "applicationSplitPathField", "applicationSplitAddButton", "applicationSplitClearButton"])
            verify(revealSettingsControl(page, name).width <= page.width - 40)
        revealSettingsControl(page, "applicationSplitToggle")
        verify(splitTest.saveScreenshot(page, "application-page-" + data.language + ".png"))
        assertInert()
    }
}
