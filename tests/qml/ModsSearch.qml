import QtQuick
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
        property string launchedRepository: ""
        function install(url) { requestedUrl = url }
        function launch(repository) { launchedRepository = repository }
    }

    ModsPage {
        id: page
        anchors.fill: parent
        mods: manager
    }

    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        manager.installed = [
            { name: "Météo Tools", repository: "owner/weather", version: "2.0.0", revision: "aabbccdd", providesMcp: false },
            { name: "Diagnostics", repository: "devour/mcp", version: "1.1.0", revision: "00112233", providesMcp: true },
        ]
        manager.requestedUrl = ""
        manager.launchedRepository = ""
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

        manager.installed = []
        verify(!search.visible)
        compare(findChild(page, "installedModsEmptyState").text, "No mods installed")
    }

    function test_externalModActionsDependOnLaunchAvailability() {
        manager.installed = [
            { name: "Desktop Tools", repository: "owner/desktop", version: "2.0.0",
                revision: "aabbccdd", external: true, canLaunch: true },
            { name: "Unavailable Tools", repository: "owner/unsupported", version: "1.1.0",
                revision: "00112233", external: true, canLaunch: false },
        ]
        compare(manager.launchedRepository, "")
        const openMod = findChild(page, "openExternalModButton")
        verify(openMod.visible)
        verify(openMod.enabled)
        compare(openMod.text, "Open mod")
        const openRepository = findChild(page, "openModRepositoryButton")
        verify(openRepository.visible)
        compare(openRepository.text, "Open repository")
        openMod.clicked()
        compare(manager.launchedRepository, "owner/desktop")
    }
}
