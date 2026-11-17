pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Devices signed in with this key: name, platform and last activity, with
// rename and remote sign-out. Shown only once the server has answered with
// a list (see ClientDevicesController.offered).
Rectangle {
    id: panel

    required property var controller

    // Index of the row whose rename field is open; -1 when none.
    property int renaming: -1

    // Signed-out devices are history, not something to manage: only active
    // ones (and subscription observations) are listed and counted.
    // The controller notifies on every lifecycle change; a new array would
    // rebuild every row and drop the hover state of its buttons (the outline
    // blinked). Rows are replaced only when something they show changed.
    property var shownDevices: []
    property string shownKey: ""
    readonly property int activeCount: shownDevices.filter(
        device => device.state === "active" && !device.subscriptionObservation).length

    function syncDevices() {
        const rows = panel.controller
            ? panel.controller.devices.filter(device => device.state !== "revoked") : []
        const key = JSON.stringify(rows.map(device => [device.id, device.name, device.platform,
            device.state, device.thisDevice, device.subscriptionObservation, device.appVersion,
            device.lastConnectedAt, device.trafficUsed, device.trafficTotal,
            device.renameOffered, device.revokeOffered]))
        if (key !== panel.shownKey) {
            panel.shownKey = key
            panel.shownDevices = rows
        }
    }

    onControllerChanged: syncDevices()
    Component.onCompleted: syncDevices()

    // A change needs a list the server signed within the last minute. The
    // buttons stay put regardless: a change made on an older list first
    // refreshes it quietly, then runs (see run/perform).
    property var pendingAction: null

    function perform(action) {
        if (action.kind === "rename") {
            return panel.controller.rename(action.id, action.name)
        }
        return panel.controller.revoke(action.id, true, panel.controller.confirmationToken)
    }

    function run(action) {
        if (panel.controller.fresh) {
            return panel.perform(action)
        }
        panel.pendingAction = action
        if (!panel.controller.refresh()) {
            panel.pendingAction = null
            return false
        }
        return true
    }

    Connections {
        target: panel.controller
        function onChanged() {
            panel.syncDevices()
            if (panel.pendingAction === null || panel.controller.busy) {
                return
            }
            const action = panel.pendingAction
            panel.pendingAction = null
            if (panel.controller.fresh) {
                panel.perform(action)
            }
        }
    }

    function formatTime(iso) {
        if (!iso || iso.length === 0) {
            return qsTr("unknown")
        }
        const value = new Date(iso)
        return isNaN(value.getTime()) ? iso : value.toLocaleString(Qt.locale(), Locale.ShortFormat)
    }

    function formatGigabytes(bytes) {
        const value = Number(bytes)
        return isNaN(value) ? "" : (value / 1e9).toFixed(value >= 1e10 ? 0 : 1)
    }

    implicitHeight: column.implicitHeight + Theme.spacingMedium * 2
    radius: Theme.radiusMedium
    color: Theme.surfaceElevated
    border.width: 1
    border.color: Theme.outline

    ColumnLayout {
        id: column

        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: Theme.spacingMedium
        spacing: Theme.spacingSmall

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.spacingSmall

            Label {
                Layout.fillWidth: true
                text: qsTr("My devices")
                color: Theme.textPrimary
                font.pixelSize: Theme.fontLabel
                font.bold: true
                wrapMode: Text.WordWrap
            }

            Label {
                visible: panel.controller && panel.controller.deviceLimit > 0
                text: panel.controller
                    ? qsTr("%1 of %2").arg(panel.activeCount).arg(panel.controller.deviceLimit)
                    : ""
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
            }

            AbstractButton {
                id: refreshButton

                objectName: "devicesRefreshButton"
                implicitWidth: 32
                implicitHeight: 32
                hoverEnabled: true
                enabled: panel.controller && !panel.controller.busy
                Accessible.role: Accessible.Button
                Accessible.name: qsTr("Refresh the list")
                ToolTip.visible: Theme.hoverTooltipsEnabled && hovered
                ToolTip.text: qsTr("Refresh the list")
                ToolTip.delay: 400
                onClicked: panel.controller.refresh()

                background: Rectangle {
                    radius: width / 2
                    color: refreshButton.down || refreshButton.hovered
                        ? Theme.surfaceInteractive : "transparent"
                }

                contentItem: Item {
                    AppIcon {
                        id: refreshIcon

                        anchors.centerIn: parent
                        width: 18
                        height: 18
                        name: "refresh"
                        color: Theme.textSecondary

                        RotationAnimation on rotation {
                            running: panel.controller && panel.controller.busy
                            loops: Animation.Infinite
                            from: 0
                            to: 360
                            duration: 900
                            onRunningChanged: if (!running) refreshIcon.rotation = 0
                        }
                    }
                }
            }
        }

        Label {
            Layout.fillWidth: true
            visible: text.length > 0
            text: panel.controller ? panel.controller.message : ""
            textFormat: Text.PlainText
            wrapMode: Text.WordWrap
            color: Theme.textSecondary
            font.pixelSize: Theme.fontCaption
        }

        Repeater {
            model: panel.shownDevices

            delegate: ColumnLayout {
                id: row

                required property var modelData
                required property int index

                Layout.fillWidth: true
                Layout.topMargin: Theme.spacingTiny
                spacing: 2

                Rectangle {
                    Layout.fillWidth: true
                    Layout.bottomMargin: Theme.spacingSmall
                    implicitHeight: 1
                    color: Theme.outline
                }

                Label {
                    Layout.fillWidth: true
                    text: row.modelData.thisDevice
                        ? qsTr("%1 (this device)").arg(row.modelData.name)
                        : row.modelData.name
                    textFormat: Text.PlainText
                    wrapMode: Text.WordWrap
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontBody
                    font.bold: row.modelData.thisDevice
                }

                Label {
                    Layout.fillWidth: true
                    text: {
                        if (row.modelData.subscriptionObservation) {
                            return qsTr("Seen through a subscription link; VPN activity is not confirmed")
                        }
                        if (row.modelData.state === "revoked") {
                            return qsTr("Signed out; removing VPN access may still be in progress")
                        }
                        let parts = [row.modelData.platform]
                        if (row.modelData.appVersion) {
                            parts.push(qsTr("version %1").arg(row.modelData.appVersion))
                        }
                        if (row.modelData.lastConnectedAt) {
                            parts.push(qsTr("last connected %1").arg(panel.formatTime(row.modelData.lastConnectedAt)))
                        }
                        if (row.modelData.trafficUsed.length > 0) {
                            parts.push(row.modelData.trafficTotal.length > 0
                                ? qsTr("%1 of %2 GB").arg(panel.formatGigabytes(row.modelData.trafficUsed))
                                    .arg(panel.formatGigabytes(row.modelData.trafficTotal))
                                : qsTr("%1 GB").arg(panel.formatGigabytes(row.modelData.trafficUsed)))
                        }
                        return parts.filter(part => part && part.length > 0).join("  ·  ")
                    }
                    textFormat: Text.PlainText
                    wrapMode: Text.WordWrap
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                }

                RowLayout {
                    Layout.fillWidth: true
                    Layout.topMargin: Theme.spacingTiny
                    visible: panel.renaming === row.index
                    spacing: Theme.spacingSmall

                    TextField {
                        id: renameField

                        objectName: "deviceRenameField"
                        Layout.fillWidth: true
                        placeholderText: qsTr("New device name")
                        maximumLength: 128
                        color: Theme.textPrimary
                        placeholderTextColor: Theme.textSecondary
                        font.pixelSize: Theme.fontBody
                        leftPadding: Theme.spacingMedium
                        rightPadding: Theme.spacingMedium
                        Accessible.name: placeholderText
                        onAccepted: saveButton.clicked()

                        background: Rectangle {
                            implicitHeight: Theme.controlHeight
                            radius: height / 2
                            color: Theme.surface
                            border.width: 1
                            border.color: renameField.activeFocus ? Theme.primary : Theme.outline
                        }
                    }

                    AppButton {
                        id: saveButton

                        text: qsTr("Save")
                        highlighted: true
                        enabled: row.modelData.renameOffered && !panel.controller.busy
                            && renameField.text.trim().length > 0
                        onClicked: {
                            if (panel.run({ "kind": "rename", "id": row.modelData.id,
                                            "name": renameField.text.trim() })) {
                                renameField.clear()
                                panel.renaming = -1
                            }
                        }
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    visible: row.modelData.renameOffered || row.modelData.revokeOffered
                    spacing: Theme.spacingTiny

                    AppButton {
                        visible: row.modelData.renameOffered
                        enabled: !panel.controller.busy
                        // Outlined, not flat: a flat button had no contour until hovered.
                        text: panel.renaming === row.index ? qsTr("Cancel") : qsTr("Rename")
                        font.pixelSize: Theme.fontCaption
                        onClicked: {
                            panel.renaming = panel.renaming === row.index ? -1 : row.index
                            if (panel.renaming === row.index) {
                                renameField.text = row.modelData.name
                                renameField.forceActiveFocus()
                            }
                        }
                    }

                    AppButton {
                        objectName: "deviceRevokeButton"
                        visible: row.modelData.revokeOffered
                        enabled: !panel.controller.busy
                        danger: true
                        text: qsTr("Sign out")
                        font.pixelSize: Theme.fontCaption
                        onClicked: {
                            confirmation.targetId = row.modelData.id
                            confirmation.targetName = row.modelData.name
                            confirmation.open()
                        }
                    }

                    Item {
                        Layout.fillWidth: true
                    }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            visible: panel.controller && panel.controller.pending
            spacing: Theme.spacingTiny

            AppButton {
                objectName: "devicesRetryButton"
                // Outlined like the row actions above.
                text: qsTr("Retry the saved change")
                font.pixelSize: Theme.fontCaption
                enabled: parent.visible && !panel.controller.busy
                onClicked: panel.controller.retryPending()
            }

            AppButton {
                objectName: "devicesDiscardButton"
                text: qsTr("Forget it")
                font.pixelSize: Theme.fontCaption
                enabled: parent.visible && !panel.controller.busy
                onClicked: {
                    discard.token = panel.controller.pendingDiscardToken
                    discard.open()
                }
            }
        }
    }

    AppDialog {
        id: discard

        property string token: ""

        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(400, parent ? parent.width - 32 : 400)
        title: qsTr("Forget the saved change?")
        modal: true
        standardButtons: Dialog.Ok | Dialog.Cancel

        contentItem: Label {
            text: qsTr("The server may already have applied it. Forgetting it here does not undo it there; refresh the list afterwards.")
            textFormat: Text.PlainText
            wrapMode: Text.WordWrap
            color: Theme.textPrimary
        }

        onAccepted: panel.controller.discardPending(true, token)
    }

    AppDialog {
        id: confirmation

        objectName: "deviceRevokeConfirmation"

        property string targetId: ""
        property string targetName: ""

        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(400, parent ? parent.width - 32 : 400)
        title: qsTr("Sign this device out?")
        modal: true
        standardButtons: Dialog.Ok | Dialog.Cancel

        contentItem: Label {
            text: qsTr("%1 will lose access. Finishing the sign-out may take a little time.").arg(confirmation.targetName)
            textFormat: Text.PlainText
            wrapMode: Text.WordWrap
            color: Theme.textPrimary
        }

        onAccepted: panel.run({ "kind": "revoke", "id": targetId })
    }
}
