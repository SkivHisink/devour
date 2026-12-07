import QtQuick
import QtTest
import Devour

TestCase {
    name: "ServerDirectory"
    width: 440
    height: 800
    visible: true
    when: windowShown

    FontLoader {
        id: applicationUiFont
        source: Qt.platform.os === "windows" ? "file:///C:/Windows/Fonts/segoeui.ttf" : ""
    }

    QtObject {
        id: controller
        property var entryServers: [
            { code: "entry_a", displayName: "Entry A", city: "München", countryCode: "de",
              protocols: ["wireguard"], pingHost: "entry.example.com" },
            { code: "entry_b", displayName: "Entry B", city: "Paris", protocols: ["hysteria2"] },
        ]
        property string exitRegion: "de"
        property var exits: ({ available: false })
        property var subscription: ({ available: false })
        property bool clientProfileReady: true
        property bool openVpnLanConnected: false
        property bool openVpnLanProtectionRetained: false
        property bool openVpnLanAvailable: false
        property QtObject keyPool: QtObject {
            property var keys: [{ serverId: "a", serverLabel: "Lab router" },
                                { serverId: "a", serverLabel: "Lab router" }]
        }
        function countryName(code) { return code === "de" ? "Germany" : code }
        function flagSource(code) { return code === "de" ? Qt.resolvedUrl("../../app/flags/de.png") : "" }
    }

    RouteSettings {
        id: route
        applicationController: controller
    }

    ServerDirectoryPage {
        id: catalog
        anchors.fill: parent
        routeSettings: route
    }

    Component {
        id: locationsComponent
        LocationsPage { routeSettings: route }
    }

    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        if (Qt.platform.os === "windows") {
            tryCompare(applicationUiFont, "status", FontLoader.Ready)
            catalog.font.family = applicationUiFont.name
        }
        controller.exits = { available: false, source: "profile" }
        findChild(catalog, "serverDirectorySearch").text = ""
    }

    function test_searchCoversPlacesCodesAndProtocolsAndCanBeCleared() {
        compare(catalog.rows.map(row => row.kind).join(","), "entry,entry,exit")
        const search = findChild(catalog, "serverDirectorySearch")
        search.text = "  MUNCHEN wireguard  "
        compare(catalog.rows.length, 1)
        compare(catalog.rows[0].code, "entry_a")
        search.text = "Germany"
        compare(catalog.rows.map(row => row.kind).join(","), "entry,exit")
        search.text = "entry_b"
        compare(catalog.rows[0].city, "Paris")
        search.text = "Lab router"
        compare(catalog.rows.length, 0)
        verify(findChild(catalog, "serverDirectoryEmptyState").visible)
        mouseClick(findChild(search, "clearSearchButton"))
        compare(search.text, "")
        compare(catalog.rows.length, 3)
    }

    function test_flagsAndPingTargetsComeFromPublishedMetadata() {
        controller.exits = { available: true, source: "operator", chooseExit: true,
            current: "de1", options: [{ code: "de1", region: "de", label: "Berlin",
                pingHost: "exit.example.com" }] }
        const list = findChild(catalog, "serverDirectoryList")
        tryCompare(list, "count", 3)
        tryVerify(() => list.itemAtIndex(0) && list.itemAtIndex(1) && list.itemAtIndex(2))
        compare(String(list.itemAtIndex(0).flagSource), String(controller.flagSource("de")))
        compare(String(list.itemAtIndex(1).flagSource), "")
        compare(String(list.itemAtIndex(2).flagSource), String(controller.flagSource("de")))
        compare(catalog.pingHosts.join(","), "entry.example.com,exit.example.com")
        compare(catalog.formatPing(17), "17 ms")
        compare(catalog.formatPing(0), "0 ms")
        compare(catalog.formatPing(-1), "No ping reply")
        compare(catalog.formatPing(undefined), "")
        if (languageTestDriver.screenshotsEnabled()) {
            wait(250)
            verify(languageTestDriver.saveScreenshot(catalog, "servers.png"))
        }
        const search = findChild(catalog, "serverDirectorySearch")
        search.text = "Paris"
        compare(catalog.pingHosts.length, 0)
        compare(findChild(catalog, "serverDirectoryPing").enabled, false)
    }

    function test_locationsDistinguishFallbackFromOperatorList() {
        const locations = createTemporaryObject(locationsComponent, catalog, { width: 400, height: 620 })
        verify(locations !== null)
        const notice = findChild(locations, "locationsStatus")
        compare(notice.text, "The exit list is unavailable. Showing the region from your profile.")
        controller.exits = { available: true, source: "operator", chooseExit: true,
            current: "de1", options: [{ code: "de1", region: "de", label: "Berlin" }] }
        compare(notice.text, "Your provider returned one exit point for this device.")
        controller.exits = { available: true, source: "cache", chooseExit: true,
            current: "de1", options: [{ code: "de1", region: "de", label: "Berlin" },
                                    { code: "de2", region: "de", label: "Munich", locked: true }] }
        compare(notice.text, "Showing the last downloaded exit list.")
        compare(locations.rows.length, 2)
        compare(locations.displayRows.length, 1)
        compare(locations.displayRows[0].count, 2)
        locations.expandedRegion = "de"
        compare(locations.displayRows.length, 3)
        compare(catalog.rows.filter(row => row.kind === "exit").length, 2)
    }
}
