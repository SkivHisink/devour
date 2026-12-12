import QtQuick
import QtQuick.Controls.Basic
import QtTest
import Devour

TestCase {
    name: "ModsSearch"
    width: 440
    height: 640
    visible: true
    when: windowShown

    QtObject {
        id: manager
        property var installed: []
        readonly property bool busy: false
        readonly property string error: ""
        readonly property bool agentAvailable: true
        readonly property string mcpProvider: ""
        property string requestedUrl: ""
        property string openedRepository: ""
        property bool panelLaunchAllowed: true
        property var panel: null
        property var events: []
        function install(url) { requestedUrl = url }
        function openPanel(repository) {
            openedRepository = repository
            if (panelLaunchAllowed)
                panel = { repository, status: "starting" }
            return panelLaunchAllowed
        }
        function panelEvent(repository, id, value) {
            events = events.concat([{ repository, id, value }])
        }
    }

    TextEdit {
        id: clipboardBuffer
        visible: false
    }

    StackView {
        id: navigation
        anchors.fill: parent
        initialItem: page
    }

    ModsPage {
        id: page
        mods: manager
        onPanelRequested: (repository, modName) => navigation.push(panelComponent,
            { "repository": repository, "modName": modName }, StackView.Immediate)
    }

    Component {
        id: panelComponent
        ModPanelPage {
            mods: manager
            onBackRequested: navigation.pop(StackView.Immediate)
        }
    }

    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        if (navigation.depth > 1)
            navigation.pop(null, StackView.Immediate)
        manager.installed = [
            { name: "Météo Tools", repository: "owner/weather", version: "2.0.0", revision: "aabbccdd", providesMcp: false },
            { name: "Diagnostics", repository: "devour/mcp", version: "1.1.0", revision: "00112233", providesMcp: true },
        ]
        manager.requestedUrl = ""
        manager.openedRepository = ""
        manager.panelLaunchAllowed = true
        manager.panel = null
        manager.events = []
        findChild(page, "modRepositoryUrl").text = ""
        findChild(page, "installedModsSearch").text = ""
    }

    function test_searchMatchesAcrossFieldsAndCanBeCleared() {
        const search = findChild(page, "installedModsSearch")
        search.text = "  METEO 2.0  "
        compare(page.installedRows.length, 1)
        compare(page.installedRows[0].repository, "owner/weather")

        search.text = "missing"
        compare(page.installedRows.length, 0)
        compare(findChild(page, "installedModsEmptyState").text, "No matching mods")
        mouseClick(findChild(search, "clearSearchButton"))
        compare(search.text, "")
        compare(page.installedRows.length, 2)

        search.text = "devour/mcp"
        compare(page.installedRows[0].name, "Diagnostics")
        search.forceActiveFocus()
        keyClick(Qt.Key_Escape)
        compare(page.installedRows.length, 2)
    }

    function test_repositoryInputInstallsIndependentlyOfSearch() {
        const search = findChild(page, "installedModsSearch")
        search.text = "weather"
        const repository = findChild(page, "modRepositoryUrl")
        repository.text = "https://github.com/devour/example"
        repository.forceActiveFocus()
        keyClick(Qt.Key_Return)
        compare(manager.requestedUrl, repository.text)
        compare(search.text, "weather")
        compare(page.installedRows.length, 1)

        const replacement = manager.installed[1]
        manager.installed = [manager.installed[0]]
        compare(search.text, "weather")
        manager.installed = []
        verify(!search.visible)
        compare(findChild(page, "installedModsEmptyState").text, "No mods installed")
        compare(search.text, "")
        manager.installed = [replacement]
        verify(search.visible)
        compare(page.installedRows.length, 1)
        compare(page.installedRows[0].repository, replacement.repository)
    }

    function test_legacyModUpdatesFromItsExistingCard() {
        manager.installed = [
            { name: "Old Tools", repository: "owner/legacy", version: "2.0.0", revision: "aabbccdd",
                external: true, requiresPanelUpdate: true },
            { name: "Unavailable Tools", repository: "owner/unsupported", version: "1.1.0", revision: "00112233",
                external: true, canOpenPanel: false },
        ]
        verify(findChild(page, "modPanelUpdateNotice").visible)
        const update = findChild(page, "updateLegacyModButton")
        verify(update.visible)
        update.clicked()
        compare(manager.requestedUrl, "https://github.com/owner/legacy")
        compare(manager.openedRepository, "")
        compare(navigation.currentItem, page)
        compare(findChild(page, "openModRepositoryButton").text, "Open repository")
    }

    function readyPanel(status, draft, detailsVisible) {
        return {
            repository: "owner/desktop",
            status: "ready",
            title: "<i>Tools</i>",
            rows: [
                { id: "status", kind: "text", label: "Status" },
                { id: "profile", kind: "select", label: "Profile" },
                { id: "draft", kind: "input", label: "Name" },
                { id: "details", kind: "multiline", label: "Details" },
                { id: "start", kind: "action", label: "<b>Start</b>" },
            ],
            state: {
                status: { value: status },
                profile: { value: "primary", options: [
                    { value: "primary", label: "<b>Primary</b>" },
                    { value: "alternate", label: "Alternate" },
                ] },
                draft: { value: draft },
                details: { value: "Configuration text", visible: detailsVisible },
                start: { enabled: true },
            },
        }
    }

    function test_embeddedPanelUpdatesControlsWithoutReplacingDrafts() {
        manager.installed = [
            { name: "Desktop Tools", repository: "owner/desktop", version: "2.0.0", revision: "aabbccdd",
                external: true, canOpenPanel: true },
        ]
        const open = findChild(page, "openModPanelButton")
        manager.panelLaunchAllowed = false
        open.clicked()
        compare(navigation.currentItem, page)
        manager.panelLaunchAllowed = true
        open.clicked()
        compare(manager.openedRepository, "owner/desktop")
        compare(navigation.depth, 2)
        const embedded = navigation.currentItem
        compare(embedded.objectName, "modPanelPage")
        compare(embedded.header.title, "Desktop Tools")
        verify(!embedded.ready)

        manager.panel = readyPanel("<b>Ready</b>", "draft", false)
        compare(embedded.header.title, "<i>Tools</i>")
        const status = findChild(embedded, "modPanelControl-status")
        compare(status.text, "<b>Ready</b>")
        compare(status.textFormat, Text.PlainText)
        const picker = findChild(embedded, "modPanelControl-profile")
        compare(picker.displayText, "<b>Primary</b>")
        compare(picker.contentItem.textFormat, Text.PlainText)
        picker.popup.open()
        tryVerify(() => picker.popup.contentItem.itemAtIndex(0) !== null)
        const option = picker.popup.contentItem.itemAtIndex(0)
        compare(option.contentItem.text, "<b>Primary</b>")
        compare(option.contentItem.textFormat, Text.PlainText)
        picker.popup.close()
        const details = findChild(embedded, "modPanelRow-details")
        verify(!details.visible)
        const draft = findChild(embedded, "modPanelControl-draft")
        draft.forceActiveFocus()
        verify(draft.activeFocus)
        keyClick(Qt.Key_End)
        keyClick(Qt.Key_X)
        compare(draft.text, "draftx")

        manager.panel = readyPanel("Checking…", "remote", true)
        compare(findChild(embedded, "modPanelControl-draft"), draft)
        compare(draft.text, "draftx")
        compare(status.text, "Checking…")
        verify(details.visible)
        const action = findChild(embedded, "modPanelControl-start")
        compare(action.contentItem.textFormat, Text.PlainText)
        action.clicked()
        compare(manager.events, [
            { repository: "owner/desktop", id: "draft", value: "draftx" },
            { repository: "owner/desktop", id: "start", value: null },
        ])
        picker.activated(1)
        compare(manager.events[2], { repository: "owner/desktop", id: "profile", value: "alternate" })
        const editor = findChild(embedded, "modPanelControl-details")
        editor.forceActiveFocus()
        editor.text = "Pending edit"
        manager.panel = readyPanel("Checking…", "remote", false)
        verify(!details.visible)
        manager.panel = readyPanel("Checking…", "remote", true)
        verify(details.visible)
        compare(editor.text, "Configuration text")
        compare(manager.events.length, 3)

        clipboardBuffer.text = "a".repeat(16384)
        clipboardBuffer.selectAll()
        clipboardBuffer.copy()
        editor.forceActiveFocus()
        editor.selectAll()
        keyClick(Qt.Key_V, Qt.ControlModifier)
        compare(editor.text.length, 16384)
        verify(findChild(embedded, "modPanelLimit-details").visible)
        action.clicked()
        picker.activated(1)
        compare(manager.events.length, 3)

        editor.selectAll()
        keyClick(Qt.Key_X)
        action.clicked()
        compare(manager.events[3], { repository: "owner/desktop", id: "details", value: "x" })
        compare(manager.events[4], { repository: "owner/desktop", id: "start", value: null })

        draft.forceActiveFocus()
        draft.selectAll()
        keyClick(Qt.Key_V, Qt.ControlModifier)
        compare(draft.text.length, 4096)
        action.clicked()
        compare(manager.events[5].value.length, 4096)
        compare(manager.events[6], { repository: "owner/desktop", id: "start", value: null })
        embedded.backRequested()
        compare(navigation.currentItem, page)
        compare(manager.panel.status, "ready")
    }
}
