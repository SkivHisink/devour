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
        readonly property QtObject samplePool: QtObject {
            property var keys: [{ serverId: "a", serverLabel: "Lab router" },
                                { serverId: "a", serverLabel: "Lab router" }]
        }
        property QtObject keyPool: samplePool
        property var appliedEntries: []
        property string requestedExit: ""
        function selectExit(code) { requestedExit = code }
        property var requestedModes: []
        property bool acceptModes: true
        property var automaticHosts: []
        property var automaticResults: null
        function setExitMode(mode) {
            requestedModes = requestedModes.concat([mode])
            if (acceptModes) exits = Object.assign({}, exits, { mode: mode })
            return acceptModes
        }
        function automaticExitHosts() { return automaticHosts }
        function chooseAutomaticExit(results) { automaticResults = results }
        function setEntryPool(codes) { appliedEntries = codes; return true }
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

    Component {
        id: poolEditorComponent
        ServersPage { routeSettings: route }
    }

    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        catalogTab.visible = false
        if (Qt.platform.os === "windows") {
            tryCompare(applicationUiFont, "status", FontLoader.Ready)
            catalog.font.family = applicationUiFont.name
        }
        controller.keyPool = controller.samplePool
        controller.appliedEntries = []
        controller.requestedExit = ""
        controller.requestedModes = []
        controller.acceptModes = true
        controller.automaticHosts = []
        controller.automaticResults = null
        controller.entryServers = controller.defaultEntryServers
        controller.exits = { available: false, source: "profile" }
        route.entryMode = "auto"
        route.poolCodes = []
        route.serverCode = ""
        route.protocolPinned = false
        route.protocolIndex = 0
        catalog.pingResults = {}
        catalog.pingMeasuredAt = {}
        findChild(catalog, "serverDirectoryType").currentIndex = 0
        findChild(catalog, "serverDirectoryFastest").checked = false
        findChild(catalog, "serverDirectorySearch").text = ""
        catalogTab.visible = true
    }

    function rowCodes() {
        return catalog.rows.map(row => row.code).join(",")
    }

    function test_roleFilterCombinesWithSearchAndCanBeCleared() {
        const type = findChild(catalog, "serverDirectoryType")
        const search = findChild(catalog, "serverDirectorySearch")
        const clear = findChild(catalog, "serverDirectoryClearFilters")
        const targets = catalog.pingTargetKey
        compare(type.currentText, "All servers")
        type.forceActiveFocus()
        keyClick(Qt.Key_Down)
        compare(rowCodes(), "entry_a,entry_b")
        search.text = "Germany"
        compare(rowCodes(), "entry_a")
        keyClick(Qt.Key_Down)
        compare(rowCodes(), "de")
        compare(catalog.pingTargetKey, targets)
        search.text = "Paris"
        compare(catalog.rows.length, 0)
        compare(findChild(catalog, "serverDirectoryEmptyState").text, "No matching servers")
        verify(waitForPolish(catalog.Window.window))
        verify(clear.visible)
        mouseClick(clear)
        compare(type.currentIndex, 0)
        compare(search.text, "")
        verify(!clear.visible)
        compare(rowCodes(), "entry_a,entry_b,de")
    }

    function test_narrowFilterBarStacksControls() {
        const type = findChild(catalog, "serverDirectoryType")
        const fastest = findChild(catalog, "serverDirectoryFastest")
        const originalWidth = width
        try {
            width = 300
            verify(waitForPolish(catalog.Window.window))
            verify(fastest.y >= type.y + type.height)
            verify(fastest.x + fastest.width <= fastest.parent.width + 1)
            verify(type.x + type.width <= type.parent.width + 1)
        } finally {
            width = originalWidth
        }
    }

    function test_fastestFirstKeepsTiesAndUnavailableEntriesInCatalogOrder() {
        if (!findChild(catalog, "serverDirectoryProbe").available) skip("Server ping is unavailable on this build.")
        catalogTab.visible = false
        controller.entryServers = [
            { code: "missing" },
            { code: "first", pingHost: "192.0.2.1" },
            { code: "failed", pingHost: "192.0.2.2" },
            { code: "second", pingHost: "192.0.2.3" },
            { code: "fast", pingHost: "192.0.2.4" }
        ]
        const targets = catalog.pingTargetKey
        const now = Date.now()
        catalog.pingMeasuredAt = { "192.0.2.1": now, "192.0.2.2": now, "192.0.2.3": now, "192.0.2.4": now }
        catalog.pingResults = { "192.0.2.1": 10, "192.0.2.2": -1, "192.0.2.3": 10, "192.0.2.4": 0 }
        catalogTab.visible = true
        const fastest = findChild(catalog, "serverDirectoryFastest")
        const original = "missing,first,failed,second,fast,de"
        compare(rowCodes(), original)
        verify(waitForPolish(catalog.Window.window))
        mouseClick(fastest)
        compare(rowCodes(), "fast,first,second,missing,failed,de")
        compare(catalog.pingTargetKey, targets)
        catalog.pingResults = { "192.0.2.1": 10, "192.0.2.2": -1, "192.0.2.3": 3 }
        compare(rowCodes(), "second,first,missing,failed,fast,de")
        route.poolCodes = ["first"]
        route.entryMode = "pool"
        compare(rowCodes(), "first,missing,failed,second,fast,de")
        mouseClick(fastest)
        compare(rowCodes(), original)
    }

    function test_fastestFirstKeepsExitsSeparateAndFollowsTheEligibleEntry() {
        catalogTab.visible = false
        controller.entryServers = [
            { code: "entry_a", pingHost: "192.0.2.1" },
            { code: "entry_b", pingHost: "192.0.2.2" }
        ]
        controller.exits = { available: true, source: "operator", chooseExit: true, current: "x", options: [
            { code: "locked", locked: true, region: "de", label: "Berlin", entryPings: [{ entry: "entry_a", rttMs: 0 }] },
            { code: "x", region: "dk", label: "Copenhagen", entryPings: [{ entry: "entry_a", rttMs: 50 }, { entry: "entry_b", rttMs: 2 }] },
            { code: "y", region: "fr", label: "Paris", entryPings: [{ entry: "entry_a", rttMs: 1 }, { entry: "entry_b", rttMs: 20 }] }
        ] }
        catalog.pingResults = { "192.0.2.1": 15, "192.0.2.2": 18 }
        findChild(catalog, "serverDirectoryFastest").checked = true
        compare(rowCodes(), "entry_a,entry_b,y,x,locked")
        findChild(catalog, "serverDirectoryType").currentIndex = 2
        compare(rowCodes(), "y,x,locked")
        route.serverCode = "entry_b"
        route.entryMode = "server"
        compare(rowCodes(), "x,y,locked")
        catalog.pingResults = { "192.0.2.2": -1 }
        compare(rowCodes(), "locked,x,y")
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

    function test_exitMeasurementRespectsProtocolAndEntryTogether() {
        catalogTab.visible = false
        controller.entryServers = [
            { code: "entry_a", protocols: ["wireguard"], pingHost: "192.0.2.1" },
            { code: "entry_b", protocols: ["openvpn", "xray"], pingHost: "192.0.2.2" },
            { code: "entry_c", protocols: ["wireguard"], pingHost: "192.0.2.2" }
        ]
        const samples = [{ entry: "entry_a", rttMs: 75 }, { entry: "entry_b", rttMs: 20 }]
        catalog.pingResults = { "192.0.2.1": 4, "192.0.2.2": 18 }
        compare(catalog.exitMeasurement(samples).entry, "entry_a")

        route.protocolIndex = route.availableProtocolOptions.findIndex(option => option.catalogCode === "xray")
        route.protocolPinned = true
        compare(route.selectedProtocolCatalogCode, "xray")
        compare(catalog.pingHosts.join(","), "192.0.2.2")
        compare(catalog.exitMeasurement(samples).entry, "entry_b")
        compare(catalog.exitMeasurement([{ entry: "entry_c", rttMs: 10 }]), undefined)

        route.entryMode = "server"
        route.serverCode = "entry_a"
        compare(catalog.pingHosts.length, 0)
        compare(catalog.exitMeasurement(samples), undefined)
        route.protocolPinned = false
        compare(catalog.exitMeasurement(samples).entry, "entry_a")
    }

    function test_entryPoolDraftFollowsCodesAcrossRefresh() {
        catalogTab.visible = false
        controller.keyPool = null
        const editor = createTemporaryObject(poolEditorComponent, catalogTab)
        verify(editor !== null)
        editor.draftMode = "pool"
        editor.toggleSelected(1)
        compare(editor.selectedCodes().join(","), "entry_a")

        const a = { code: "entry_a", displayName: "Renamed A" }
        const b = { code: "entry_b", displayName: "Renamed B" }
        const c = { code: "entry_c", displayName: "New C" }
        controller.entryServers = [b, a, c]
        compare(editor.selectedCodes().join(","), "entry_a")
        compare(editor.selectedCount, 1)
        controller.entryServers = [b, c]
        compare(editor.selectedCount, 0)
        verify(!editor.draftValid)
        controller.entryServers = [c, b, a]
        compare(editor.selectedCodes().join(","), "entry_a")
        editor.apply()
        compare(controller.appliedEntries.join(","), "entry_a")
    }

    function test_entryPoolEmptyDraftAndExplicitReset() {
        catalogTab.visible = false
        controller.keyPool = null
        route.poolCodes = ["entry_b"]
        route.entryMode = "pool"
        const editor = createTemporaryObject(poolEditorComponent, catalogTab)
        verify(editor !== null)
        compare(editor.selectedCodes().join(","), "entry_b")
        editor.setAllSelected(false)
        controller.entryServers = [{ code: "entry_b" }, { code: "entry_c" }]
        compare(editor.selectedCount, 0)
        verify(!editor.draftValid)
        editor.setAllSelected(true)
        controller.entryServers = [{ code: "entry_c" }, { code: "entry_b" }, { code: "entry_d" }]
        compare(editor.selectedCodes().join(","), "entry_c,entry_b")
        editor.resetDraft()
        compare(editor.selectedCodes().join(","), "entry_b")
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

    function test_selectedDirectoryPausesProbesWhileItsWindowIsHidden() {
        const probe = findChild(catalog, "serverDirectoryProbe")
        if (!probe.available) skip("Server ping is unavailable on this build.")
        const window = catalog.Window.window
        const host = "192.0.2.234"
        window.hide()
        try {
            // The selected page stays visible within the window. The test
            // address is discarded by ServerPing before any ICMP or DNS work.
            verify(catalog.visible)
            controller.entryServers = [{ code: "hidden", pingHost: host, protocols: ["wireguard"] }]
            compare(catalog.pingHosts.join(","), host)
            wait(350)
            compare(catalog.pingResults[host], undefined)
        } finally {
            window.show()
        }
        tryVerify(() => catalog.pingResults[host] === -1)
    }

    function test_conflictingExitIsNotMarkedAsApplied() {
        const locations = createTemporaryObject(locationsComponent, catalog, { width: 400, height: 620 })
        verify(locations !== null)
        const options = [{ code: "de1", region: "de", label: "Berlin", compatible: true },
                         { code: "dk1", region: "dk", label: "Copenhagen", compatible: false }]
        controller.exits = { available: true, source: "operator", chooseExit: true,
            current: "de1", options: options }
        verify(locations.isCurrent("de1"))
        verify(!route.exitSwitchEnabled)
        controller.exits = { available: true, source: "operator", chooseExit: true,
            current: "dk1", error: "exit_route_conflict", options: options }
        compare(route.currentExitOption, null)
        compare(route.currentExitRegion, "")
        compare(route.exitSummary, "Exit not applied")
        verify(!locations.isCurrent("dk1"))
        compare(findChild(locations, "locationsStatus").text, route.exitRouteConflictText)
        tryVerify(() => !!findChild(locations, "location_dk1"))
        verify(!findChild(locations, "location_dk1").enabled)
        verify(findChild(locations, "location_de1").enabled)
        verify(route.exitSwitchEnabled)
        route.selectExit("dk1")
        compare(controller.requestedExit, "")
        route.selectExit("de1")
        compare(controller.requestedExit, "de1")
    }

    function exitsWithMode(mode, extra) {
        return Object.assign({ available: true, source: "operator", chooseExit: true,
            current: "de1", chosenCode: "de1", mode: mode, blocked: "",
            options: [{ code: "de1", region: "de", label: "Berlin", compatible: true, exact: true },
                      { code: "dk1", region: "dk", label: "Copenhagen", compatible: true, exact: false }] },
            extra || {})
    }

    function test_exitModeFollowsTheController() {
        const locations = createTemporaryObject(locationsComponent, catalog, { width: 400, height: 900 })
        verify(locations !== null)
        const choice = findChild(locations, "exitModeChoice")
        const status = findChild(locations, "locationsStatus")
        // A plan without the choice and an own server have no modes.
        controller.exits = exitsWithMode(undefined)
        verify(!choice.visible)
        controller.exits = exitsWithMode("automatic", { chooseExit: false })
        verify(!choice.visible)

        controller.exits = exitsWithMode("automatic")
        tryVerify(() => choice.visible)
        const automatic = findChild(locations, "exitMode_automatic")
        const preferred = findChild(locations, "exitMode_preferred")
        const required = findChild(locations, "exitMode_required")
        verify(automatic.checked && !preferred.checked && !required.checked)
        verify(waitForPolish(locations.Window.window))
        for (const row of [automatic, preferred, required]) {
            verify(row.height >= row.contentItem.implicitHeight)
            verify(row.x + row.width <= choice.width + 1)
        }

        mouseClick(required)
        compare(controller.requestedModes, ["required"])
        verify(required.checked && !automatic.checked)
        tryVerify(() => !!findChild(locations, "location_dk1"))
        compare(findChild(locations, "location_dk1").reach, "Cannot be the required exit point")
        compare(findChild(locations, "location_de1").reach, "")

        controller.exits = exitsWithMode("required", { blocked: "exit_unavailable" })
        compare(status.text, "The required exit point is unavailable now. The VPN waits for it.")
        compare(route.exitSummary, "Waiting for the required exit")
        // Without a list the mode can still be given up.
        controller.exits = { available: false, source: "profile", mode: "required", blocked: "list_unavailable" }
        verify(choice.visible)
        compare(status.text, "The required exit point cannot be checked yet. The VPN waits for the exit list.")
        controller.exits = exitsWithMode("preferred", { chosenCode: "dk1" })
        compare(status.text, "Your preferred exit point is Copenhagen. Traffic leaves through Berlin now.")
        // An older service names no exact exit, so none can be required.
        verify(required.visible)
        controller.exits = exitsWithMode("preferred", { options: [
            { code: "de1", region: "de", label: "Berlin", compatible: true, exact: false },
            { code: "dk1", region: "dk", label: "Copenhagen", compatible: true, exact: false }] })
        verify(preferred.visible && !required.visible)
    }

    function test_refusedExitModeKeepsTheSelection() {
        const locations = createTemporaryObject(locationsComponent, catalog, { width: 400, height: 900 })
        verify(locations !== null)
        controller.exits = exitsWithMode("preferred")
        controller.acceptModes = false
        const refused = findChild(locations, "exitModeRefused")
        verify(!refused.visible)
        route.setExitMode("required")
        verify(refused.visible)
        verify(findChild(locations, "exitMode_preferred").checked)
        verify(!findChild(locations, "exitMode_required").checked)
        // The refusal belongs to the exit it was checked against.
        controller.exits = exitsWithMode("preferred", { current: "dk1", chosenCode: "dk1" })
        verify(!refused.visible)
    }

    function test_pickingTheAutomaticExitKeepsIt() {
        const locations = createTemporaryObject(locationsComponent, catalog, { width: 400, height: 900 })
        verify(locations !== null)
        controller.exits = exitsWithMode("automatic")
        tryVerify(() => !!findChild(locations, "location_de1"))
        findChild(locations, "location_de1").clicked()
        compare(controller.requestedModes, ["preferred"])
        compare(controller.requestedExit, "")
        findChild(locations, "location_de1").clicked()
        compare(controller.requestedModes, ["preferred"])
    }

    function test_automaticExitMeasuresOnlyWhenChosen() {
        const locations = createTemporaryObject(locationsComponent, catalog, { width: 400, height: 900 })
        verify(locations !== null)
        controller.exits = exitsWithMode("preferred")
        route.setExitMode("required")
        verify(!route.choosingExit)
        compare(controller.automaticResults, null)
        // Connected, there is nothing to ping: the reported delays decide.
        route.setExitMode("automatic")
        verify(!route.choosingExit)
        compare(controller.automaticResults, {})
        controller.automaticResults = null
        controller.automaticHosts = ["127.0.0.1"]
        if (!route.exitProbe.available) skip("No ICMP on this system")
        route.setExitMode("automatic")
        verify(route.choosingExit)
        compare(findChild(locations, "locationsStatus").text, "Measuring the exit points…")
        verify(!findChild(locations, "exitMode_preferred").enabled)
        tryVerify(() => controller.automaticResults !== null, 10000)
        verify(!route.choosingExit)
        verify(controller.automaticResults["127.0.0.1"] !== undefined)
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
