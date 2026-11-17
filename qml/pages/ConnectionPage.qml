pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Connection settings: tunnel protocol, adaptive routing, the auxiliary
// OpenVPN LAN tunnel and the user's own servers. The exit point has its own
// Locations page. The state itself lives in the shared RouteSettings, so
// leaving this page loses nothing.
Page {
    id: page

    required property RouteSettings routeSettings
    readonly property var applicationController:
        routeSettings.applicationController
    readonly property string openVpnUnavailableReason:
        applicationController && typeof applicationController.openVpnUnavailableReason === "string"
            ? applicationController.openVpnUnavailableReason : ""
    readonly property bool activationComplete: applicationController !== null
        && (applicationController.demoMode || applicationController.clientProfileReady
            || applicationController.clientLifecycleState.startsWith("enrolled"))

    // OpenVpnComponentReport on desktop, null elsewhere.
    property var openVpnComponent: null
    // The auxiliary local .ovpn tunnel uses the Windows agent and firewall.
    // Android has its own VpnService, which owns the single primary tunnel.
    property string platformName: Qt.platform.os
    readonly property bool lanVpnSupported:
        !Theme.mobilePlatform && platformName !== "android" && platformName !== "ios"

    signal backRequested()
    signal serversRequested()

    background: Rectangle {
        color: Theme.background
    }

    header: PageHeader {
        title: qsTr("Protocol and routing")
        onBackClicked: page.backRequested()
    }

    OpenVpnLanDialog {
        id: openVpnLanDialog

        objectName: "openVpnLanDialog"
        applicationController: page.applicationController
        componentReport: page.openVpnComponent
        platformName: page.platformName
    }


    ScrollView {
        id: settingsScroll

        anchors.fill: parent
        clip: true
        contentWidth: availableWidth
        Binding { target: settingsScroll; property: "contentHeight"; value: settingsContent.implicitHeight; when: Theme.mobilePlatform }
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

        ColumnLayout {
            id: settingsContent
            width: Math.max(
                0,
                settingsScroll.availableWidth - Theme.spacingLarge * 2)
            x: Theme.spacingLarge
            Binding { target: settingsContent; property: "height"; value: implicitHeight; when: Theme.mobilePlatform }
            spacing: Theme.spacingMedium

            Label {
                objectName: "connectionActivationHint"
                Layout.fillWidth: true
                Layout.topMargin: Theme.spacingMedium
                visible: !page.activationComplete
                text: qsTr("Available after activation")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }

            RouteProtocolSettings {
                Layout.fillWidth: true
                Layout.topMargin: Theme.spacingMedium
                visible: page.activationComplete
                routeSettings: page.routeSettings
            }

            SettingCard {
                objectName: "openVpnLanSetting"
                visible: page.activationComplete && page.lanVpnSupported
                title: qsTr("Additional VPN tunnels")
                subtitle: page.routeSettings.lanVpnSummary
                accented: page.routeSettings.lanVpnConnected
                    || page.routeSettings.lanVpnProtected
                actionText: qsTr("CONFIGURE")
                actionEnabled: page.lanVpnSupported && page.applicationController !== null
                onActionClicked: {
                    if (page.lanVpnSupported) openVpnLanDialog.open()
                }
            }

            SettingCard {
                objectName: "customServerSetting"
                visible: page.applicationController && page.applicationController.keyPool !== undefined
                    && page.applicationController.keyPool !== null
                title: qsTr("Saved VPN keys")
                subtitle: qsTr("Manage your servers and other providers' keys in Entry points.")
                actionText: page.applicationController && page.applicationController.keyPool
                    ? qsTr("OPEN") : qsTr("UNAVAILABLE")
                actionEnabled: page.applicationController && page.applicationController.keyPool !== undefined
                    && page.applicationController.keyPool !== null
                onActionClicked: page.serversRequested()
            }

            Item { Layout.fillWidth: true; implicitHeight: Theme.spacingLarge }
        }
    }
}
