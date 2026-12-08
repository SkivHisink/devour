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
        readonly property var defaultEntryServers: [
            { code: "entry_a", displayName: "Entry A", city: "München", countryCode: "de",
              protocols: ["wireguard"], pingHost: "192.0.2.1" },
            { code: "entry_b", displayName: "Entry B", city: "Paris", protocols: ["hysteria2"] },
        ]
        property var entryServers: defaultEntryServers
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
        function flagSource(code) {
            return ["de", "dk", "ru"].includes(code) ? Qt.resolvedUrl("../../app/flags/" + code + ".png") : ""
        }
    }

    RouteSettings {
        id: route
        applicationController: controller
    }

    Item {
        id: catalogTab
        anchors.fill: parent
        ServerDirectoryPage {
            id: catalog
            anchors.fill: parent
            routeSettings: route
        }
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
        controller.entryServers = controller.defaultEntryServers
        controller.exits = { available: false, source: "profile" }
        route.entryMode = "auto"
        route.poolCodes = []
        findChild(catalog, "serverDirectorySearch").text = ""
        catalogTab.visible = true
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
        controller.entryServers = [
            { code: "entry_a", displayName: "Entry A", city: "Moscow", countryCode: "ru",
              protocols: ["wireguard"], pingHost: "192.0.2.1" },
            controller.defaultEntryServers[1]
        ]
        controller.exits = { available: true, source: "operator", chooseExit: true,
            current: "dk1", options: [{ code: "dk1", region: "dk", label: "Copenhagen",
                pingHost: "192.0.2.2", entryPings: [{ entry: "entry_a", rttMs: 42 }] }] }
        const list = findChild(catalog, "serverDirectoryList")
        tryCompare(list, "count", 3)
        tryVerify(() => list.itemAtIndex(0) && list.itemAtIndex(1) && list.itemAtIndex(2))
        compare(String(list.itemAtIndex(0).flagSource), String(controller.flagSource("ru")))
        compare(String(list.itemAtIndex(1).flagSource), "")
        compare(String(list.itemAtIndex(2).flagSource), String(controller.flagSource("dk")))
        for (const index of [0, 2]) {
            const row = list.itemAtIndex(index)
            const flag = findChild(row, "navigationRowFlag")
            tryCompare(flag, "status", Image.Ready)
            verify(flag.visible && flag.width > flag.height)
            verify(!findChild(row, "navigationRowIconBackground").visible)
        }
        verify(findChild(list.itemAtIndex(1), "navigationRowIconBackground").visible)
        compare(catalog.pingHosts.join(","), "192.0.2.1")
        compare(catalog.formatPing(17), "17 ms")
        compare(catalog.formatPing(0), "0 ms")
        compare(catalog.formatPing(-1), "No ping reply")
        compare(catalog.formatPing(undefined), "—")
        compare(list.itemAtIndex(1).trailingText, "—")
        if (languageTestDriver.screenshotsEnabled()) {
            wait(250)
            verify(languageTestDriver.saveScreenshot(catalog, "servers.png"))
        }
        const search = findChild(catalog, "serverDirectorySearch")
        search.text = "Paris"
        compare(catalog.pingHosts.length, 1)
        verify(!findChild(catalog, "serverDirectoryPing"))
    }

    function test_legacyExitHostDoesNotScheduleADirectPing() {
        controller.exits = { available: true, source: "operator", chooseExit: true,
            current: "dk1", options: [{ code: "dk1", region: "dk", label: "Copenhagen",
                pingHost: "192.0.2.2" }] }
        const list = findChild(catalog, "serverDirectoryList")
        tryCompare(list, "count", 3)
        tryVerify(() => list.itemAtIndex(2) !== null)
        compare(list.itemAtIndex(2).trailingText, "—")
        verify(!catalog.pingHosts.includes("192.0.2.2"))
    }

    function test_exitUsesClosestEnabledEntryAndMarksPoolExclusions() {
        catalogTab.visible = false
        controller.entryServers = [
            { code: "entry_a", displayName: "Entry A", pingHost: "192.0.2.1" },
            { code: "entry_b", displayName: "Entry B", pingHost: "192.0.2.2" }
        ]
        controller.exits = { available: true, source: "operator", chooseExit: true,
            current: "dk1", options: [{ code: "dk1", region: "dk", label: "Copenhagen",
                entryPings: [{ entry: "entry_a", rttMs: 75 }, { entry: "entry_b", rttMs: 20 }] }] }
        catalog.pingMeasuredAt = { "192.0.2.1": Date.now(), "192.0.2.2": Date.now() }
        catalog.pingResults = { "192.0.2.1": 4, "192.0.2.2": 18 }
        catalogTab.visible = true
        const list = findChild(catalog, "serverDirectoryList")
        tryCompare(list, "count", 3)
        tryVerify(() => list.itemAtIndex(2) && list.itemAtIndex(2).trailingText === "75 ms")
        verify(list.itemAtIndex(2).value.includes("Via Entry A"))
        route.poolCodes = ["entry_b"]
        route.entryMode = "pool"
        tryVerify(() => list.itemAtIndex(2) && list.itemAtIndex(2).trailingText === "20 ms")
        verify(list.itemAtIndex(2).value.includes("Via Entry B"))
        verify(list.itemAtIndex(0).value.includes("Excluded from pool"))
        verify(list.itemAtIndex(0).opacity < list.itemAtIndex(1).opacity)
        compare(catalog.pingHosts.join(","), "192.0.2.2")
        compare(catalog.pingResults["192.0.2.2"], 18)
    }

    function test_pingsAllTargetsOnlyWhenTheDirectoryIsShown() {
        const probe = findChild(catalog, "serverDirectoryProbe")
        if (!probe.available) skip("Server ping is unavailable on this build.")
        catalogTab.visible = false
        compare(catalog.visible, false)
        // Documentation addresses are rejected before sending ICMP, so the real
        // probe exercises batch completion without external network access.
        controller.entryServers = Array.from({length: 65}, (_, index) => ({
            code: "auto_" + (index + 10), displayName: "Auto " + (index + 10),
            pingHost: "192.0.2." + (index + 10), protocols: ["wireguard"]
        }))
        const search = findChild(catalog, "serverDirectorySearch")
        search.text = "auto_74"
        compare(catalog.rows.length, 1)
        compare(catalog.pingHosts.length, 65)
        wait(300)
        compare(probe.running, false)
        compare(catalog.pingResults["192.0.2.74"], undefined)

        catalogTab.visible = true
        const list = findChild(catalog, "serverDirectoryList")
        tryVerify(() => catalog.pingHosts.every(host => catalog.pingResults[host] !== undefined))
        tryVerify(() => list.itemAtIndex(0) && list.itemAtIndex(0).trailingText === "No ping reply")
        compare(catalog.pingResults["192.0.2.10"], -1)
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
