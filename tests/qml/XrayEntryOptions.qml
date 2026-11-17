import QtQuick
import QtTest
import Devour

TestCase {
    name: "XrayEntryOptions"
    when: windowShown

    QtObject {
        id: controller
        property var entryServers: []
        property string exitRegion: "de"
        property var exits: ({ available: false })
        property int translationRevision: 0
        function countryName(code) { return code }
    }

    RouteSettings {
        id: route
        applicationController: controller
        catalogEnforced: true
        catalogReady: true
    }

    function init() {
        route.protocolPinned = false
        route.acceptedProtocolCatalogCode = ""
        route.catalogProtocols = ["wireguard", "xray"]
    }

    function test_oldCatalogDoesNotOfferUnissuedProtocols() {
        compare(route.availableProtocolOptions.length, 2)
        compare(route.availableProtocolOptions[1].label, "VLESS / Reality")
    }

    function test_newEntriesKeepOneExitAndSeparateProtocolChoices() {
        route.catalogProtocols = ["xray", "vmess", "trojan", "shadowsocks", "vless_tls"]
        compare(route.availableProtocolOptions.length, 5)
        compare(route.availableProtocolOptions[1].catalogCode, "vmess")
        compare(route.availableProtocolOptions[1].label, "VMess")
        compare(route.availableProtocolOptions[2].catalogCode, "trojan")
        compare(route.availableProtocolOptions[2].label, "Trojan")
        compare(route.availableProtocolOptions[3].catalogCode, "shadowsocks")
        compare(route.availableProtocolOptions[3].label, "Shadowsocks")
        compare(route.availableProtocolOptions[4].catalogCode, "vless_tls")
        compare(route.availableProtocolOptions[4].label, "VLESS + TLS")
        route.protocolPinned = true
        route.protocolIndex = 1
        compare(route.selectedProtocolCatalogCode, "vmess")
        compare(route.currentExitRegion, "de")
        route.protocolIndex = 2
        compare(route.selectedProtocolCatalogCode, "trojan")
        compare(route.currentExitRegion, "de")
        route.protocolIndex = 3
        compare(route.selectedProtocolCatalogCode, "shadowsocks")
        compare(route.currentExitRegion, "de")
        route.protocolIndex = 4
        compare(route.selectedProtocolCatalogCode, "vless_tls")
        compare(route.currentExitRegion, "de")
        compare(route.exitOptions.length, 1)
    }

    function test_diagnosticsNames() {
        compare(Diagnostics.serviceProtocolMessage("vmess"), "VMess")
        compare(Diagnostics.serviceProtocolMessage("trojan"), "Trojan")
        compare(Diagnostics.serviceProtocolMessage("shadowsocks"), "Shadowsocks")
        compare(Diagnostics.serviceProtocolMessage("vless_tls"), "VLESS + TLS")
    }

    function test_newProtocolLabelsHaveEveryTranslation_data() {
        return ["ru", "en", "de", "fr", "hi", "zh", "es"].map(function(language) {
            return { tag: language, language: language }
        })
    }

    function test_newProtocolLabelsHaveEveryTranslation(data) {
        const contexts = ["RouteSettings", "Diagnostics", "ApplicationController",
            "devour::app::ApplicationController"]
        const labels = ["Shadowsocks", "VLESS + TLS"]
        for (let contextIndex = 0; contextIndex < contexts.length; ++contextIndex) {
            for (let labelIndex = 0; labelIndex < labels.length; ++labelIndex) {
                compare(languageTestDriver.expectedTranslation(data.language,
                    contexts[contextIndex], labels[labelIndex]), labels[labelIndex])
            }
        }
    }
}
