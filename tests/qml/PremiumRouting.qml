import QtQuick
import QtTest
import Devour

// No application composition, service, network or entitlement inference.
TestCase {
    id: testCase
    name: "PremiumRouting"
    when: windowShown
    width: 440
    height: 800
    visible: true
    property bool showServers: false

    Rectangle { anchors.fill: parent; color: Theme.background }

    QtObject {
        id: controller
        property var entryServers: [
            { code: "entry_a", displayName: "Entry A", city: "City A" },
            { code: "entry_b", displayName: "Entry B", city: "City B" }
        ]
        property string exitRegion: "de"
        property var exits: ({ available: false })
        property int translationRevision: 0
        property string openVpnUnavailableReason: ""
        property var unavailableProtocolMessages: []
        property bool openVpnLanConnected: false
        property bool openVpnLanProtectionRetained: false
        property string openVpnLanState: "idle"
        property bool openVpnLanAvailable: false
        property string openVpnComponentState: "unavailable"
        property string openVpnLanError: ""
        function countryName(code) { return code }
        function setEntryPool(codes) { return true }
    }

    RouteSettings {
        id: route
        applicationController: controller
    }

    RouteProtocolSettings {
        id: protocolSettings
        width: parent.width
        visible: !testCase.showServers
        routeSettings: route
    }

    ServersPage {
        id: servers
        anchors.fill: parent
        visible: testCase.showServers
        routeSettings: route
    }

    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        languageTestDriver.resetFixture()
        showServers = false
        route.entryMode = "auto"
        route.poolCodes = []
        route.serverCode = ""
        route.protocolPinned = false
        route.connectionLocked = false
    }

    function test_adaptiveControlDoesNotPretendToApplyRouting() {
        const card = findChild(protocolSettings, "adaptiveRoutingSetting")
        verify(card !== null && card.visible)
        compare(card.toggleVisible, false)
        compare(card.toggleEnabled, false)
        compare(card.accented, false)
        compare(card.subtitle, "Disabling adaptive routing requires Premium.")
        const status = findChild(protocolSettings, "adaptiveRoutingProviderManaged")
        verify(status !== null && status.visible)
        compare(status.text, "Routing is managed by your provider. App controls will be available in a later update.")
        compare(route.adaptiveSummary, "Routing managed by provider")
        compare(route.customized, false)
        // Even an emitted card signal cannot record an unapplied routing mode.
        card.toggled(false)
        compare(route.adaptiveSummary, "Routing managed by provider")
        compare(route.customized, false)
    }

    function test_foreignEntryPolicyKeepsExitChoiceSeparate() {
        showServers = true
        const policy = findChild(servers, "foreignEntryPremiumPolicy")
        verify(policy !== null && policy.visible)
        compare(policy.text, "Foreign entry points require Premium. Your exit country is chosen separately.")
        compare(servers.servers.length, 2)
        compare(servers.servers[0].code, "entry_a")
        compare(servers.servers[1].code, "entry_b")
        compare(route.currentExitRegion, "de")
        compare(route.exitOptions.length, 1)
        verify(route.entryChoiceEnabled)
    }

    function test_premiumMessagesSwitchAcrossAllShippedLanguages() {
        const card = findChild(protocolSettings, "adaptiveRoutingSetting")
        const status = findChild(protocolSettings, "adaptiveRoutingProviderManaged")
        const policy = findChild(servers, "foreignEntryPremiumPolicy")
        for (const language of ["ru", "en", "de", "fr", "hi", "zh", "es"]) {
            languageTestDriver.preferences.language = language
            for (const message of [
                [card, "subtitle", "RouteProtocolSettings", "Disabling adaptive routing requires Premium."],
                [status, "text", "RouteProtocolSettings", "Routing is managed by your provider. App controls will be available in a later update."],
                [policy, "text", "ServersPage", "Foreign entry points require Premium. Your exit country is chosen separately."],
                [route, "adaptiveSummary", "RouteSettings", "Routing managed by provider"]
            ]) {
                const expected = languageTestDriver.expectedTranslation(language, message[2], message[3])
                verify(expected.length > 0, "Missing Premium message for " + language)
                tryCompare(message[0], message[1], expected)
            }
        }
    }

    function test_optionalRussianAndGermanScreenshots() {
        if (!languageTestDriver.screenshotsEnabled()) {
            skip("Set DEVOUR_LANGUAGE_SCREENSHOT_DIR for isolated UI previews")
        }
        for (const language of ["ru", "de"]) {
            languageTestDriver.preferences.language = language
            showServers = false
            wait(100)
            verify(languageTestDriver.saveScreenshot(testCase, "premium-routing-" + language + ".png"))
            showServers = true
            wait(100)
            verify(languageTestDriver.saveScreenshot(testCase, "premium-entries-" + language + ".png"))
        }
    }
}
