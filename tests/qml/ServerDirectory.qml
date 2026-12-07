import QtQuick
import QtTest
import Devour

TestCase {
    name: "ServerDirectory"
    width: 440
    height: 800
    when: windowShown

    QtObject {
        id: controller
        property var entryServers: [
            { code: "entry_a", displayName: "Entry A", city: "Berlin", protocols: ["wireguard"] }
        ]
        property string exitRegion: "de"
        property var exits: ({ available: false })
        property var subscription: ({ available: false })
        property bool clientProfileReady: true
        property QtObject keyPool: QtObject {
            property var keys: [{ serverId: "a", serverLabel: "Lab router" },
                                { serverId: "a", serverLabel: "Lab router" }]
        }
        function countryName(code) { return code === "de" ? "Germany" : code }
        function flagSource(code) { return "" }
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
        controller.exits = { available: false, source: "profile" }
        findChild(catalog, "serverDirectorySearch").text = ""
    }

    function test_listShowsBothRouteRolesAndSavedGroups() {
        compare(catalog.rows.map(row => row.kind).join(","), "entry,exit,saved")
        compare(catalog.rows[2].name, "Lab router")
        const search = findChild(catalog, "serverDirectorySearch")
        search.text = "wireguard"
        compare(catalog.rows.length, 1)
        compare(catalog.rows[0].code, "entry_a")
        search.text = "lab"
        compare(catalog.rows.length, 1)
        compare(catalog.rows[0].kind, "saved")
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
