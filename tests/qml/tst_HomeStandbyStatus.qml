import QtQuick
import QtTest
import Devour

// Public service state only: no agent, endpoint, profile or network access.
TestCase {
    id: testCase
    name: "HomeStandbyStatus"
    width: 440
    height: 800
    visible: true
    when: windowShown

    QtObject {
        id: controller
        property bool online: true
        property bool busy: false
        property bool automaticBackupAvailable: true
        property bool trafficCountersAvailable: true
        property real sessionReceivedBytes: 0
        property real sessionSentBytes: 0
        property bool stopRetryAvailable: false
        property bool offlineProtected: false
        property string connectionState: "Online"
        property string protectionState: "Protected"
        property bool trafficProtected: true
        property bool demoMode: false
        property bool clientNeedsAccessKey: false
        property bool clientRecoverable: false
        property bool clientProfileReady: true
        property string clientLifecycleError: "none"
        property bool canStart: false
        property bool canRetry: false
        property bool clientLifecycleBusy: false
        property string homeActionError: ""
        property string standbyRouteSummary: "ENX-02 (Hysteria2)"
        property string standbyState: "Ready"
        property string temporaryExitRegion: ""
        property int translationRevision: 0
        property string activeRouteSummary: "ENX-01 (WireGuard)"
        property string startUnavailableReason: ""
        property string connectionProgress: ""
        property bool stopping: false
        property var updateDiscoveryController: null
        property var subscription: ({available: false})
        property var entryServers: []
        property string exitRegion: "pl"
        property var exits: ({available: false})
        property bool openVpnLanConnected: false
        property bool openVpnLanProtectionRetained: false
        property bool openVpnLanAvailable: false
        property string openVpnLanState: "unsupported"
        property string openVpnComponentState: "unsupported"
        property string openVpnLanError: "none"
        signal connectionChanged()
        function countryName(code) { return code }
        function flagSource(code) { return "" }
    }
    RouteSettings { id: route; applicationController: controller }
    HomePage {
        id: home
        anchors.fill: parent
        applicationController: controller
        routeSettings: route
    }

    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        controller.online = true
        controller.busy = false
        controller.automaticBackupAvailable = true
        controller.standbyState = "Ready"
        controller.standbyRouteSummary = "ENX-02 (Hysteria2)"
    }

    function expected(source) {
        return qsTranslate("HomePage", Qt.platform.os === "ios" ? "Reserve unavailable" : source)
    }

    function test_readyUsesVerifiedServiceRouteAndProtocol_data() {
        return [{tag: "wireguard", route: "ENX-02 (WireGuard)"},
            {tag: "amneziawg", route: "ENX-03 (AmneziaWG)"},
            {tag: "hysteria2", route: "ENX-04 (Hysteria2)"},
            {tag: "xray", route: "ENX-05 (VLESS)"},
            {tag: "openvpn", route: "ENX-06 (OpenVPN)"}]
    }

    function test_readyUsesVerifiedServiceRouteAndProtocol(data) {
        controller.standbyRouteSummary = data.route
        compare(home.standbyStatus, expected(home.mobilePlatform ? "Reserve ready: %1" : "Reserve: %1 ready").arg(data.route))
        compare(findChild(home, "standbyStatus").text, home.standbyStatus)
        // The OS locale may be Russian while this isolated host has no
        // application translator installed. Assert exact Russian text only
        // when the actual HomePage catalog is Russian; source-text behavior
        // is already asserted above on the untranslated host.
        if (Qt.locale().name === "ru_RU" && Qt.platform.os !== "ios"
                && expected("Reserve unavailable") === "Резерв недоступен")
            compare(home.standbyStatus, home.mobilePlatform
                ? "Резерв готов: " + data.route : "Резерв: " + data.route + " готов")
        controller.automaticBackupAvailable = false
        compare(home.standbyStatus, expected(home.mobilePlatform ? "Reserve ready: %1" : "Reserve: %1 ready").arg(data.route))
    }

    function test_coldAutomaticCandidateIsNeverWarmReady_data() {
        return [{tag: "unavailable", state: "Unavailable"},
            {tag: "unsupported", state: "Unsupported"}, {tag: "failed", state: "Failed"}]
    }

    function test_coldAutomaticCandidateIsNeverWarmReady(data) {
        controller.standbyState = data.state
        controller.automaticBackupAvailable = true
        compare(home.standbyStatus, expected("Reserve unavailable"))
    }

    function test_preparingAndPromotionFollowServiceState() {
        controller.standbyState = "Preparing"
        compare(home.standbyStatus, expected("Reserve: %1 preparing").arg("ENX-02 (Hysteria2)"))
        controller.standbyState = "Promoting"
        compare(home.standbyStatus, expected("Reserve is taking over"))
        controller.online = false
        compare(home.standbyStatus, "")
        controller.busy = true
        compare(home.standbyStatus, expected("Reserve is taking over"))
    }

    function test_homeHasNoAdditionalLanEntryPoint() {
        compare(findChild(home, "openVpnLanButton"), null)
        compare(findChild(home, "openVpnLanSetting"), null)
        compare(findChild(home, "openVpnLanDialog"), null)
    }
}
