import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Root of the Settings tab: one row per settings page. Each row opens its
// page in this tab; nothing here pops up over the window.
Page {
    id: page

    required property var applicationController
    required property RouteSettings routeSettings
    property bool quitAvailable: true

    // Local split tunnelling (desktop); absent where the platform has none.
    property var splitTunnel: null
    property var routingRules: null

    signal applicationRequested()
    signal splitTunnelRequested()
    signal routingRulesRequested()
    signal locationsRequested()
    signal serversRequested()
    signal connectionRequested()
    signal localNetworksRequested()
    signal activationRequested()
    signal aboutRequested()
    signal quitRequested()

    background: Rectangle {
        color: Theme.background
    }

    header: PageHeader {
        title: qsTr("Settings")
        backVisible: false
    }

    ScrollView {
        id: scroll

        anchors.fill: parent
        clip: true
        contentWidth: availableWidth
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

        ColumnLayout {
            width: scroll.availableWidth
            spacing: 0

            NavigationRow {
                objectName: "applicationSettingsRow"

                Layout.fillWidth: true
                iconName: "application"
                text: qsTr("Application")
                value: Qt.platform.os === "android" || Qt.platform.os === "ios"
                    ? qsTr("Language, devices and reset") : qsTr("Start, language, diagnostics, reset")
                onClicked: page.applicationRequested()
            }

            NavigationRow {
                objectName: "serversSettingsRow"

                Layout.fillWidth: true
                iconName: "servers"
                text: qsTr("Entry points")
                value: page.routeSettings.entryStatusText
                onClicked: page.serversRequested()
            }

            NavigationRow {
                objectName: "locationsSettingsRow"

                Layout.fillWidth: true
                iconName: "pin"
                text: qsTr("Exit points")
                value: page.routeSettings.exitSummary
                onClicked: page.locationsRequested()
            }

            NavigationRow {
                objectName: "connectionSettingsRow"

                Layout.fillWidth: true
                iconName: "globe"
                text: qsTr("Protocol and routing")
                value: page.routeSettings.protocolSummary
                    + "  ·  " + page.routeSettings.adaptiveSummary
                onClicked: page.connectionRequested()
            }

            NavigationRow {
                objectName: "splitTunnelSettingsRow"

                Layout.fillWidth: true
                visible: page.splitTunnel !== null && page.splitTunnel.available === true
                iconName: "sliders"
                text: qsTr("Split tunneling")
                value: {
                    if (page.splitTunnel === null) return qsTr("Off")
                    if (page.splitTunnel.applicationsEnabled)
                        return page.splitTunnel.enabled || page.splitTunnel.inverseEnabled
                            ? qsTr("On: sites and applications") : qsTr("On: application routing")
                    if (page.splitTunnel.inverseEnabled) return qsTr("On: VPN-only sites")
                    return page.splitTunnel.enabled
                        ? qsTr("On: %1 sites bypass the VPN").arg(page.splitTunnel.entries.length) : qsTr("Off")
                }
                onClicked: page.splitTunnelRequested()
            }

            NavigationRow {
                objectName: "routingRulesSettingsRow"

                Layout.fillWidth: true
                visible: page.routingRules !== null && page.routingRules.available === true
                iconName: "sliders"
                text: qsTr("Routing rules")
                value: page.routingRules !== null && page.routingRules.enabled
                    ? qsTr("On: %1 rules").arg(page.routingRules.rules.length) : qsTr("Off")
                onClicked: page.routingRulesRequested()
            }

            NavigationRow {
                objectName: "localNetworksSettingsRow"

                Layout.fillWidth: true
                iconName: "servers"
                text: qsTr("Local networks")
                value: qsTr("Devices on one entry point")
                onClicked: page.localNetworksRequested()
            }

            NavigationRow {
                objectName: "aboutSettingsRow"

                Layout.fillWidth: true
                iconName: "info"
                text: qsTr("About")
                value: Qt.application.version.length > 0
                    ? qsTr("Version %1").arg(Qt.application.version)
                    : ""
                onClicked: page.aboutRequested()
            }

            NavigationRow {
                objectName: "quitApplicationRow"

                Layout.fillWidth: true
                visible: page.quitAvailable
                iconName: "power"
                text: qsTr("Quit Devour")
                value: qsTr("Close the app completely")
                danger: true
                showChevron: false
                separatorVisible: false
                onClicked: page.quitRequested()
            }
        }
    }
}
