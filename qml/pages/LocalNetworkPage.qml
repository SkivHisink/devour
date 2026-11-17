pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

Page {
    id: page

    property var controller: null
    property var entryServers: []
    property string activeEntryCode: ""
    readonly property bool ownSource: controller !== null && controller.ownSource === true
    readonly property string sourceBinding: controller !== null && controller.sourceBinding !== undefined
        ? controller.sourceBinding : "operator"
    readonly property bool working: controller !== null && controller.busy
    readonly property bool actionsEnabled: controller !== null
        && controller.enabled && controller.available && !working
        && controller.refreshRequired !== true
        && controller.routeUpdatePending !== true && controller.routesExpired !== true
    // Create/Join are hidden, not just disabled, when the source cannot offer
    // local networks: an inactive form next to the warning looked usable.
    // A capability not yet confirmed by the server (first refresh pending or
    // failed) keeps the forms hidden; Refresh stays available.
    readonly property bool offered: controller !== null && (controller.offered !== undefined
        ? controller.offered === true : controller.enabled && controller.available)
    readonly property var networks: controller !== null ? controller.networks : []
    readonly property bool activationSupported: controller !== null && controller.activationSupported === true
    readonly property bool renameSupported: controller !== null && controller.renameSupported === true
    readonly property bool tariffExempt: ownSource
        || (controller !== null && controller.tariffExempt === true)
    readonly property bool limitsKnown: controller !== null && controller.limitsKnown === true
    readonly property int savedMemberships: limitsKnown || tariffExempt
        ? controller.savedMemberships : networks.length
    readonly property int ownedRooms: limitsKnown || tariffExempt
        ? controller.ownedRooms : networks.filter(function(network) { return network.owner }).length
    readonly property bool savedLimitReached: !tariffExempt && limitsKnown
        && controller.savedMembershipLimit >= 0
        && savedMemberships >= controller.savedMembershipLimit
    readonly property bool ownedLimitReached: !tariffExempt && limitsKnown
        && controller.ownedRoomLimit >= 0 && ownedRooms >= controller.ownedRoomLimit
    readonly property var entryOptions: ownSource
        ? (controller.ownEntryCode.length > 0
            ? [{ code: controller.ownEntryCode, label: controller.sourceLabel }] : [])
        : entryServers.map(function(entry) {
        return { code: entry.code,
            label: entry.displayName && entry.displayName.length > 0
                ? entry.displayName : entry.code }
    })

    signal backRequested()

    onSourceBindingChanged: {
        if (networkName) networkName.clear()
        if (joinInvite) joinInvite.clear()
        if (confirmation) confirmation.close()
        if (renameDialog) renameDialog.close()
        if (entryChoice) entryChoice.currentIndex = 0
    }

    function entryName(code) {
        for (let i = 0; i < entryOptions.length; ++i) {
            if (entryOptions[i].code === code) return entryOptions[i].label
        }
        return code
    }

    function confirmAction(kind, networkId, deviceId, name) {
        confirmation.action = kind
        confirmation.networkId = networkId
        confirmation.deviceId = deviceId
        confirmation.targetName = name
        confirmation.open()
    }

    function renameRoom(networkId, name) {
        if (!actionsEnabled || !renameSupported) return
        renameDialog.networkId = networkId
        renameInput.text = name
        renameDialog.open()
    }

    Component.onCompleted: {
        if (controller !== null && controller.enabled && !controller.busy) controller.refresh()
    }

    background: Rectangle { color: Theme.background }

    header: PageHeader {
        title: qsTr("Local networks")
        onBackClicked: page.backRequested()
    }

    ScrollView {
        id: scroll
        objectName: "localNetworkScroll"
        anchors.fill: parent
        clip: true
        contentWidth: availableWidth
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

        ColumnLayout {
            width: Math.max(0, scroll.availableWidth - Theme.spacingLarge * 2)
            x: Theme.spacingLarge
            spacing: Theme.spacingMedium

            Label {
                Layout.fillWidth: true
                Layout.topMargin: Theme.spacingMedium
                objectName: "localNetworkIntroduction"
                text: qsTr("Save several rooms and activate several at once. Each room works on its own entry point.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }

            Label {
                objectName: "localNetworkProtocolHint"
                Layout.fillWidth: true
                text: page.ownSource
                    ? qsTr("For your own server, connect with its WireGuard key.")
                    : qsTr("Use WireGuard or AmneziaWG for local networks. Hysteria2 and Xray do not carry local-network traffic yet.")
                color: Theme.warning
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }

            Label {
                objectName: "localNetworkGamesHint"
                Layout.fillWidth: true
                text: qsTr("For LAN games, connect to a member's tunnel IP. Automatic LAN discovery by broadcast or multicast is not supported yet.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }

            Label {
                objectName: "localNetworkSourceLabel"
                Layout.fillWidth: true
                visible: page.ownSource && page.controller.sourceLabel.length > 0
                text: page.ownSource ? qsTr("Own server: %1").arg(page.controller.sourceLabel) : ""
                textFormat: Text.PlainText
                color: Theme.textPrimary
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WrapAnywhere
            }

            Label {
                objectName: "localNetworkSourceHint"
                Layout.fillWidth: true
                visible: page.controller === null || !page.controller.enabled
                text: page.ownSource
                    ? qsTr("Connect your own WireGuard key with local-network support.")
                    : qsTr("Activate an operator key to use local networks. Saved third-party keys use their own networks.")
                color: Theme.warning
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }

            Label {
                objectName: "localNetworkUnavailable"
                Layout.fillWidth: true
                visible: page.controller !== null && page.controller.enabled
                    && !page.controller.available && page.controller.message.length === 0
                text: page.ownSource ? qsTr("Local networks are not enabled on this own server.")
                    : qsTr("This operator does not offer local networks.")
                color: Theme.warning
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }

            Label {
                objectName: "localNetworkMessage"
                Layout.fillWidth: true
                visible: text.length > 0
                text: page.controller !== null ? page.controller.message : ""
                textFormat: Text.PlainText
                color: Theme.warning
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }

            AppButton {
                objectName: "localNetworkRefresh"
                Layout.fillWidth: true
                text: page.working ? qsTr("Updating…") : qsTr("Refresh")
                enabled: page.controller !== null && page.controller.enabled && !page.working
                onClicked: page.controller.refresh()
            }

            Label {
                objectName: "localNetworkSavedLimit"
                Layout.fillWidth: true
                visible: page.offered
                text: page.tariffExempt
                    ? qsTr("Saved rooms: %1. No tariff limit on your own server.").arg(page.savedMemberships)
                    : page.limitsKnown && page.controller.savedMembershipLimit >= 0
                        ? qsTr("Saved rooms: %1 of %2").arg(page.savedMemberships).arg(page.controller.savedMembershipLimit)
                        : qsTr("Saved rooms: %1").arg(page.savedMemberships)
                color: Theme.textPrimary
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }

            Label {
                objectName: "localNetworkOwnedLimit"
                Layout.fillWidth: true
                visible: page.offered
                text: page.tariffExempt
                    ? qsTr("Rooms you own: %1. No tariff limit on your own server.").arg(page.ownedRooms)
                    : page.limitsKnown && page.controller.ownedRoomLimit >= 0
                        ? qsTr("Rooms you own: %1 of %2").arg(page.ownedRooms).arg(page.controller.ownedRoomLimit)
                        : qsTr("Rooms you own: %1").arg(page.ownedRooms)
                color: Theme.textSecondary
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }

            Label {
                objectName: "localNetworkLimitHint"
                Layout.fillWidth: true
                visible: page.offered && (page.savedLimitReached || page.ownedLimitReached)
                text: page.savedLimitReached
                    ? qsTr("You have reached the saved-room limit for this device. Leave a room before joining or creating another.")
                    : qsTr("You have reached your room ownership limit. Close a room before creating another.")
                color: Theme.warning
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }

            Label {
                Layout.fillWidth: true
                text: qsTr("Saved rooms")
                color: Theme.textPrimary
                font.pixelSize: Theme.fontSubtitle
                font.bold: true
                wrapMode: Text.WordWrap
            }

            Label {
                objectName: "localNetworkEmpty"
                Layout.fillWidth: true
                visible: page.networks.length === 0 && page.offered
                text: qsTr("You have not joined a network yet.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }

            Repeater {
                model: page.networks

                delegate: Rectangle {
                    id: networkCard
                    required property var modelData
                    Layout.fillWidth: true
                    implicitHeight: networkContent.implicitHeight + Theme.spacingMedium * 2
                    radius: Theme.radiusMedium
                    color: Theme.surface
                    border.color: Theme.outline

                    ColumnLayout {
                        id: networkContent
                        x: Theme.spacingMedium
                        y: Theme.spacingMedium
                        width: Math.max(0, networkCard.width - Theme.spacingMedium * 2)
                        spacing: Theme.spacingSmall

                        Label {
                            objectName: "localNetworkTitle_" + networkCard.modelData.id
                            Layout.fillWidth: true
                            text: networkCard.modelData.name
                            textFormat: Text.PlainText
                            color: Theme.textPrimary
                            font.pixelSize: Theme.fontSubtitle
                            font.bold: true
                            wrapMode: Text.WrapAnywhere
                        }

                        AppSwitch {
                            id: activeSwitch
                            objectName: "localNetworkActive_" + networkCard.modelData.id
                            text: qsTr("Active")
                            Accessible.name: qsTr("Activate room %1").arg(networkCard.modelData.name)
                            checked: networkCard.modelData.active === true
                            visible: page.activationSupported
                            enabled: page.actionsEnabled && page.activationSupported
                            onClicked: {
                                const requested = checked
                                // Wait for the confirmed model state, including rejected requests.
                                checked = Qt.binding(function() { return networkCard.modelData.active === true })
                                if (!page.actionsEnabled || !page.activationSupported) return
                                page.controller.setNetworkActive(networkCard.modelData.id, requested)
                            }
                        }

                        Label {
                            objectName: "localNetworkActivationUnsupported_" + networkCard.modelData.id
                            Layout.fillWidth: true
                            visible: !page.activationSupported
                            text: qsTr("This server has not confirmed support for changing room activation. Ask the operator to update it.")
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontBody
                            wrapMode: Text.WordWrap
                        }

                        Label {
                            objectName: "localNetworkInactive_" + networkCard.modelData.id
                            Layout.fillWidth: true
                            visible: networkCard.modelData.active !== true
                            text: qsTr("Inactive on this device. Activate this room to access its members.")
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontBody
                            wrapMode: Text.WordWrap
                        }

                        Label {
                            objectName: "localNetworkMembers_" + networkCard.modelData.id
                            Layout.fillWidth: true
                            text: networkCard.modelData.onlineStatusKnown === true
                                ? qsTr("Online: %1 · Members: %2").arg(networkCard.modelData.onlineMembers)
                                    .arg(networkCard.modelData.members.length)
                                : qsTr("Members: %1 · Online status unknown").arg(networkCard.modelData.members.length)
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontBody
                            wrapMode: Text.WordWrap
                        }

                        Label {
                            objectName: "localNetworkEntryHint_" + networkCard.modelData.id
                            Layout.fillWidth: true
                            text: page.ownSource
                                ? qsTr("Connect this own WireGuard key to %1 to reach these devices. This network uses only this server.")
                                    .arg(page.entryName(networkCard.modelData.entryCode))
                                : qsTr("Use entry %1 with WireGuard or AmneziaWG to reach these devices. Other entry points are outside this network.")
                                    .arg(page.entryName(networkCard.modelData.entryCode))
                            textFormat: Text.PlainText
                            color: (page.ownSource ? page.controller.enabled
                                : page.activeEntryCode === networkCard.modelData.entryCode)
                                ? Theme.textSecondary : Theme.warning
                            font.pixelSize: Theme.fontBody
                            wrapMode: Text.WordWrap
                        }

                        Repeater {
                            model: networkCard.modelData.members
                            delegate: ColumnLayout {
                                id: member
                                required property var modelData
                                Layout.fillWidth: true
                                spacing: Theme.spacingTiny

                                Label {
                                    Layout.fillWidth: true
                                    text: member.modelData.thisDevice
                                        ? qsTr("%1 (this device)").arg(member.modelData.name)
                                        : member.modelData.name
                                    textFormat: Text.PlainText
                                    color: Theme.textPrimary
                                    font.pixelSize: Theme.fontBody
                                    wrapMode: Text.WrapAnywhere
                                }
                                Label {
                                    Layout.fillWidth: true
                                    text: member.modelData.addresses.length > 0
                                        ? member.modelData.addresses.join(" · ")
                                        : qsTr("No tunnel address on this entry")
                                    textFormat: Text.PlainText
                                    color: Theme.textSecondary
                                    font.pixelSize: Theme.fontCaption
                                    wrapMode: Text.WrapAnywhere
                                }
                                Label {
                                    Layout.fillWidth: true
                                    text: member.modelData.available ? qsTr("Available at this entry") : qsTr("No access at this entry")
                                    color: member.modelData.available ? Theme.primary : Theme.textSecondary
                                    font.pixelSize: Theme.fontCaption
                                    wrapMode: Text.WordWrap
                                }
                                AppButton {
                                    objectName: "localNetworkKick_" + member.modelData.id
                                    Layout.fillWidth: true
                                    visible: networkCard.modelData.owner && !member.modelData.thisDevice
                                    text: qsTr("Remove device")
                                    danger: true
                                    enabled: page.actionsEnabled
                                    onClicked: page.confirmAction("kick", networkCard.modelData.id,
                                        member.modelData.id, member.modelData.name)
                                }
                            }
                        }

                        AppButton {
                            objectName: "localNetworkRename_" + networkCard.modelData.id
                            Layout.fillWidth: true
                            visible: networkCard.modelData.owner && page.renameSupported
                            text: qsTr("Rename room")
                            enabled: page.actionsEnabled && page.renameSupported
                            onClicked: page.renameRoom(networkCard.modelData.id, networkCard.modelData.name)
                        }
                        Label {
                            objectName: "localNetworkRenameUnsupported_" + networkCard.modelData.id
                            Layout.fillWidth: true
                            visible: networkCard.modelData.owner && !page.renameSupported
                            text: qsTr("This server has not confirmed support for renaming rooms. Ask the operator to update it.")
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontBody
                            wrapMode: Text.WordWrap
                        }
                        AppButton {
                            objectName: "localNetworkRotate_" + networkCard.modelData.id
                            Layout.fillWidth: true
                            visible: networkCard.modelData.owner
                            text: qsTr("New invitation")
                            enabled: page.actionsEnabled
                            onClicked: page.confirmAction("rotate", networkCard.modelData.id, "", networkCard.modelData.name)
                        }
                        AppButton {
                            objectName: "localNetworkLeave_" + networkCard.modelData.id
                            Layout.fillWidth: true
                            visible: !networkCard.modelData.owner
                            text: qsTr("Leave network")
                            danger: true
                            enabled: page.actionsEnabled
                            onClicked: page.confirmAction("leave", networkCard.modelData.id, "", networkCard.modelData.name)
                        }
                        AppButton {
                            objectName: "localNetworkClose_" + networkCard.modelData.id
                            Layout.fillWidth: true
                            visible: networkCard.modelData.owner
                            text: qsTr("Close network")
                            danger: true
                            enabled: page.actionsEnabled
                            onClicked: page.confirmAction("close", networkCard.modelData.id, "", networkCard.modelData.name)
                        }
                    }
                }
            }

            Label {
                Layout.fillWidth: true
                visible: page.offered
                text: qsTr("Create a network")
                color: Theme.textPrimary
                font.pixelSize: Theme.fontSubtitle
                font.bold: true
                wrapMode: Text.WordWrap
            }

            TextField {
                id: networkName
                objectName: "localNetworkName"
                Layout.fillWidth: true
                visible: page.offered
                enabled: page.actionsEnabled && !page.ownedLimitReached && !page.savedLimitReached
                maximumLength: 64
                placeholderText: qsTr("Network name")
                Accessible.name: placeholderText
                color: Theme.textPrimary
                placeholderTextColor: Theme.textSecondary
                selectionColor: Theme.primary
                selectedTextColor: Theme.background
                font.pixelSize: Theme.fontBody
                padding: Theme.spacingSmall
                selectByMouse: true
                background: Rectangle {
                    implicitHeight: Theme.controlHeight
                    radius: Theme.radiusSmall
                    color: Theme.surfaceElevated
                    border.width: 1
                    border.color: networkName.activeFocus ? Theme.primary : Theme.outline
                }
            }

            Label {
                Layout.fillWidth: true
                visible: page.offered
                text: qsTr("Entry point")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontBody
            }

            AppComboBox {
                id: entryChoice
                objectName: "localNetworkEntry"
                Layout.fillWidth: true
                visible: page.offered
                enabled: page.actionsEnabled && !page.ownedLimitReached && !page.savedLimitReached && count > 0
                model: page.entryOptions
                textRole: "label"
                Accessible.name: qsTr("Entry point")
                contentItem: Text {
                    text: entryChoice.displayText
                    textFormat: Text.PlainText
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontBody
                    verticalAlignment: Text.AlignVCenter
                    elide: Text.ElideRight
                    leftPadding: Theme.spacingSmall
                    rightPadding: entryChoice.indicator.width + Theme.spacingSmall
                }
            }

            AppButton {
                objectName: "localNetworkCreate"
                Layout.fillWidth: true
                visible: page.offered
                text: qsTr("Create")
                highlighted: true
                enabled: page.actionsEnabled && !page.ownedLimitReached && !page.savedLimitReached
                    && networkName.text.trim().length > 0
                    && entryChoice.currentIndex >= 0 && entryChoice.currentIndex < page.entryOptions.length
                onClicked: page.controller.createNetwork(
                    page.entryOptions[entryChoice.currentIndex].code, networkName.text.trim())
            }

            Label {
                Layout.fillWidth: true
                visible: page.offered
                text: qsTr("Join a network")
                color: Theme.textPrimary
                font.pixelSize: Theme.fontSubtitle
                font.bold: true
                wrapMode: Text.WordWrap
            }

            ScrollView {
                id: joinScroll
                Layout.fillWidth: true
                visible: page.offered
                Layout.minimumWidth: 0
                Layout.preferredWidth: 0
                Layout.preferredHeight: 96
                clip: true
                contentWidth: availableWidth
                ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

                TextArea {
                    id: joinInvite
                    width: joinScroll.availableWidth
                    objectName: "localNetworkJoinInvite"
                    enabled: page.actionsEnabled && !page.savedLimitReached
                    placeholderText: qsTr("Paste the invitation key")
                    Accessible.name: placeholderText
                    color: Theme.textPrimary
                    placeholderTextColor: Theme.textSecondary
                    selectionColor: Theme.primary
                    selectedTextColor: Theme.background
                    font.pixelSize: Theme.fontBody
                    padding: Theme.spacingSmall
                    inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                    wrapMode: TextEdit.WrapAnywhere
                    textFormat: TextEdit.PlainText
                    selectByMouse: true
                    onTextChanged: {
                        if (text.length > 8192) text = text.slice(0, 8192)
                    }
                    background: Rectangle {
                        radius: Theme.radiusSmall
                        color: Theme.surfaceElevated
                        border.width: 1
                        border.color: joinInvite.activeFocus ? Theme.primary : Theme.outline
                    }
                }
            }

            AppButton {
                objectName: "localNetworkJoin"
                Layout.fillWidth: true
                visible: page.offered
                text: qsTr("Join")
                enabled: page.actionsEnabled && !page.savedLimitReached && joinInvite.text.trim().length > 0
                onClicked: page.controller.joinNetwork(joinInvite.text.trim())
            }

            Label {
                Layout.fillWidth: true
                visible: page.controller !== null && page.controller.invite.length > 0
                text: qsTr("Invitation key")
                color: Theme.textPrimary
                font.pixelSize: Theme.fontSubtitle
                font.bold: true
                wrapMode: Text.WordWrap
            }

            ScrollView {
                id: inviteScroll
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                Layout.preferredWidth: 0
                Layout.preferredHeight: 112
                visible: page.controller !== null && page.controller.invite.length > 0
                clip: true
                contentWidth: availableWidth
                ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

                TextArea {
                    objectName: "localNetworkInvite"
                    width: inviteScroll.availableWidth
                    text: page.controller !== null ? page.controller.invite : ""
                    readOnly: true
                    selectByMouse: true
                    wrapMode: TextEdit.WrapAnywhere
                    textFormat: TextEdit.PlainText
                    color: Theme.textPrimary
                    selectionColor: Theme.primary
                    selectedTextColor: Theme.background
                    font.pixelSize: Theme.fontBody
                    padding: Theme.spacingSmall
                    Accessible.name: qsTr("Invitation key")
                    background: Rectangle {
                        radius: Theme.radiusSmall
                        color: Theme.surfaceElevated
                        border.width: 1
                        border.color: Theme.outline
                    }
                }
            }

            Label {
                Layout.fillWidth: true
                visible: page.controller !== null && page.controller.invite.length > 0
                text: qsTr("Select and copy this key. Share it only with people you want to add. A new invitation invalidates the previous one.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }

            Item { Layout.fillWidth: true; implicitHeight: Theme.spacingLarge }
        }
    }

    AppDialog {
        id: renameDialog
        objectName: "localNetworkRenameDialog"
        property string networkId: ""
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(400, parent ? parent.width - 32 : 400)
        modal: true
        title: qsTr("Rename room")
        standardButtons: Dialog.Ok | Dialog.Cancel
        contentItem: TextField {
            id: renameInput
            objectName: "localNetworkRenameInput"
            maximumLength: 64
            placeholderText: qsTr("Network name")
            Accessible.name: placeholderText
            color: Theme.textPrimary
            placeholderTextColor: Theme.textSecondary
            selectionColor: Theme.primary
            selectedTextColor: Theme.background
            font.pixelSize: Theme.fontBody
            padding: Theme.spacingSmall
            selectByMouse: true
            background: Rectangle {
                implicitHeight: Theme.controlHeight
                radius: Theme.radiusSmall
                color: Theme.surfaceElevated
                border.width: 1
                border.color: renameInput.activeFocus ? Theme.primary : Theme.outline
            }
        }
        onAccepted: {
            if (page.actionsEnabled && page.renameSupported && renameInput.text.trim().length > 0)
                page.controller.renameNetwork(networkId, renameInput.text.trim())
        }
    }

    AppDialog {
        id: confirmation
        objectName: "localNetworkConfirmation"
        property string action: ""
        property string networkId: ""
        property string deviceId: ""
        property string targetName: ""
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(400, parent ? parent.width - 32 : 400)
        modal: true
        title: action === "close" ? qsTr("Close network?")
            : action === "kick" ? qsTr("Remove device?")
            : action === "rotate" ? qsTr("Replace invitation?") : qsTr("Leave network?")
        standardButtons: Dialog.Ok | Dialog.Cancel
        contentItem: Label {
            text: confirmation.action === "close"
                ? qsTr("All members will lose access to %1.").arg(confirmation.targetName)
                : confirmation.action === "kick"
                    ? qsTr("%1 will lose access to this network.").arg(confirmation.targetName)
                    : confirmation.action === "rotate"
                        ? qsTr("The previous invitation to %1 will stop working. Existing members will stay.").arg(confirmation.targetName)
                        : qsTr("This device will leave %1 and lose access to its members.").arg(confirmation.targetName)
            textFormat: Text.PlainText
            wrapMode: Text.WordWrap
            color: Theme.textPrimary
        }
        onAccepted: {
            if (!page.actionsEnabled) return
            if (action === "close") page.controller.closeNetwork(networkId)
            else if (action === "kick") page.controller.kickMember(networkId, deviceId)
            else if (action === "rotate") page.controller.rotateInvite(networkId)
            else if (action === "leave") page.controller.leaveNetwork(networkId)
        }
    }
}
