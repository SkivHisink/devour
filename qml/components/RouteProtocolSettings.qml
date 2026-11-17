pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// The route's own settings - tunnel protocol and adaptive routing - shown
// where the route is chosen (exit points) and in Settings > Connection. The
// state lives in the shared RouteSettings, so both places stay in step.
ColumnLayout {
    id: section
    objectName: "routeProtocolSettings"

    required property RouteSettings routeSettings
    readonly property var applicationController: routeSettings.applicationController
    readonly property string openVpnUnavailableReason:
        applicationController && typeof applicationController.openVpnUnavailableReason === "string"
            ? applicationController.openVpnUnavailableReason : ""

    spacing: Theme.spacingMedium

    // A live reconnect pumps nested event loops. Run it only after the
    // combo box popup has closed and the delegate's click has returned:
    // inside the handler the reconnect could rebuild this model and destroy
    // the delegate still on the stack (29.10 crash), and the popup stayed open.
    // RouteSettings records a refusal of the controller itself.
    function applyProtocolChoice() {
        section.routeSettings.protocolChoiceChanged()
    }

    // Why the last protocol choice was refused, on whichever page it was
    // made: kept in the shared RouteSettings so a newer choice on the other
    // page, or another route, clears it here too. The protected-reconnect
    // refusal keeps its own wording below, shown only while the controller
    // still reports it.
    readonly property string protocolRejection: routeSettings.protocolRejection

    SettingCard {
        objectName: "tunnelProtocolSetting"
        title: qsTr("Tunnel protocol")
        // Mobile keeps the short Android subtitle; desktop keeps its live wording.
        subtitle: Theme.mobilePlatform
            ? section.routeSettings.protocolPinned
              ? qsTr("Only the chosen protocol is used")
              : qsTr("Automatic: the app picks a working protocol")
            : section.routeSettings.protocolPinned
              ? qsTr("Always use the protocol chosen below. While connected, the connection is made again through it.")
              : qsTr("Off: the protocol is chosen automatically. Turn on to choose it yourself.")
        accented: section.routeSettings.protocolPinned
        toggleVisible: true
        toggleChecked: section.routeSettings.protocolPinned
        toggleOnText: qsTr("ON")
        toggleOffText: qsTr("OFF")
        // Changeable while connected too: the connection is made again
        // through the chosen protocol.
        toggleEnabled: section.routeSettings.protocolCustomizationAvailable

        onToggled: function(checked) {
            section.routeSettings.protocolPinned = checked
            // Turning the pin on starts from the protocol the live tunnel
            // already uses, so the switch itself never reconnects; picking
            // another protocol below does.
            if (checked) section.routeSettings.selectProtocolInUse()
            Qt.callLater(section.applyProtocolChoice)
        }

        AppComboBox {
            id: protocolChoice
            useMobileDelegate: false
            objectName: "tunnelProtocolChoice"
            Layout.fillWidth: true
            visible: section.routeSettings.protocolPinned
            enabled: section.routeSettings.protocolCustomizationAvailable
            model: section.routeSettings.availableProtocolOptions
            textRole: "label"
            currentIndex: section.routeSettings.protocolIndex
            Accessible.name: qsTr("Tunnel protocol")
            property Component mobileProtocolDelegate: ItemDelegate {
                id: protocolOption
                required property var modelData
                required property int index
                // See AppComboBox: an entry's accessible Press is its click.
                Accessible.onPressAction: if (protocolOption.enabled) protocolOption.clicked()
                width: protocolChoice.width - 8
                implicitHeight: Math.max(Theme.controlHeight,
                    contentItem.paintedHeight + topPadding + bottomPadding)
                height: implicitHeight
                padding: Theme.spacingSmall
                text: modelData.label
                enabled: modelData.catalogCode !== "openvpn"
                    || section.openVpnUnavailableReason.length === 0
                highlighted: protocolChoice.highlightedIndex === index
                contentItem: Label {
                    text: protocolOption.text
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontLabel
                    wrapMode: Text.Wrap
                }
                background: Rectangle {
                    radius: Theme.radiusSmall
                    color: protocolOption.highlighted ? Theme.surfaceInteractive : "transparent"
                }
            }
            property Component desktopProtocolDelegate: ItemDelegate {
                id: desktopProtocolOption
                required property var modelData
                required property int index
                Accessible.onPressAction: if (desktopProtocolOption.enabled) desktopProtocolOption.clicked()
                width: protocolChoice.width
                text: modelData.label
                enabled: modelData.catalogCode !== "openvpn"
                    || section.openVpnUnavailableReason.length === 0
                highlighted: protocolChoice.highlightedIndex === index
            }
            delegate: Theme.mobilePlatform ? mobileProtocolDelegate : desktopProtocolDelegate
            onActivated: function(index) {
                const option = section.routeSettings.availableProtocolOptions[index]
                if (option && option.catalogCode === "openvpn"
                        && section.openVpnUnavailableReason.length > 0) {
                    protocolChoice.currentIndex = Qt.binding(function() {
                        return section.routeSettings.protocolIndex
                    })
                    return
                }
                if (index === section.routeSettings.protocolIndex) {
                    return
                }
                section.routeSettings.protocolIndex = index
                protocolChoice.popup.close()
                Qt.callLater(section.applyProtocolChoice)
            }
        }

        Label {
            objectName: "protocolReconnectBlocked"
            Layout.fillWidth: true
            // This route's refusal, until the controller confirms the
            // reconnect it was waiting for.
            visible: section.protocolRejection === "protection_reconnect_unsupported"
                && section.applicationController
                && section.applicationController.routePreferenceError === "protection_reconnect_unsupported"
            text: qsTr("The VPN service has not confirmed a protected reconnect. Try again or disconnect first.")
            textFormat: Text.PlainText
            color: Theme.warning
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }

        Label {
            objectName: "protocolChoiceRejected"
            Layout.fillWidth: true
            visible: section.protocolRejection.length > 0
                && section.protocolRejection !== "protection_reconnect_unsupported"
            // Same wording (and translations) as the entry selection refusal.
            text: {
                switch (section.protocolRejection) {
                case "no_eligible_candidate":
                    return qsTranslate("ServersPage", "These entry points do not offer the chosen protocol. Choose other entries or set the protocol to automatic.")
                case "connection_locked":
                    return qsTranslate("ApplicationController", "The VPN service is still finishing another operation.")
                default:
                    return qsTranslate("ServersPage", "This selection was not accepted for the current signed profile.")
                }
            }
            textFormat: Text.PlainText
            color: Theme.warning
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }

        Label {
            objectName: "openVpnProtocolUnavailable"
            Layout.fillWidth: true
            visible: section.openVpnUnavailableReason.length > 0
            text: qsTr("OpenVPN is unavailable. Other protocols can still be used.")
            textFormat: Text.PlainText
            color: Theme.warning
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }

        Label {
            objectName: "optionalProtocolUnavailableReasons"
            Layout.fillWidth: true
            visible: text.length > 0
            text: section.applicationController && section.applicationController.unavailableProtocolMessages !== undefined
                ? section.applicationController.unavailableProtocolMessages.join("\n") : ""
            textFormat: Text.PlainText
            color: Theme.warning
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }

        Label {
            Layout.fillWidth: true
            visible: text.length > 0
            text: section.routeSettings.catalogProtocolStatus
            color: section.routeSettings.catalogEnforced
                && !section.routeSettings.catalogReady
                ? Theme.warning
                : Theme.textSecondary
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }
    }

    SettingCard {
        objectName: "adaptiveRoutingSetting"
        title: qsTr("Adaptive routing")
        subtitle: qsTr("Disabling adaptive routing requires Premium.")
        // The old switch changed only a QML bool, never the issued route.
        // Until there is a server-authorized control, show no ON/OFF claim.
        toggleVisible: false
        toggleEnabled: false

        Label {
            objectName: "adaptiveRoutingProviderManaged"
            Layout.fillWidth: true
            text: qsTr("Routing is managed by your provider. App controls will be available in a later update.")
            color: Theme.textSecondary
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }
    }
}
