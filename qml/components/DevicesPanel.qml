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

    // A refresh may reorder devices and recreate the delegates.
    property string renameDeviceId: ""
    property string renameText: ""
    property string submittedName: ""
    property string renameError: ""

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
        if (key === panel.shownKey) return

        const editing = panel.renameDeviceId.length > 0
        const previousIndex = editing ? panel.shownDevices.findIndex(device => device.id === panel.renameDeviceId) : -1
        const nextIndex = editing ? rows.findIndex(device => device.id === panel.renameDeviceId && device.renameOffered) : -1
        const previousEditor = previousIndex >= 0 ? devicesRepeater.itemAt(previousIndex)?.renameEditor : null
        const editingPosition = previousEditor?.activeFocus ? {
            cursor: previousEditor.cursorPosition,
            anchor: previousEditor.cursorPosition === previousEditor.selectionStart
                ? previousEditor.selectionEnd : previousEditor.selectionStart
        } : null
        if (editing && nextIndex < 0) {
            panel.cancelRename()
        }
        panel.shownKey = key
        panel.shownDevices = rows
        if (editingPosition && nextIndex >= 0) {
            const editor = devicesRepeater.itemAt(nextIndex)?.renameEditor
            if (editor) {
                editor.forceActiveFocus()
                editor.cursorPosition = editingPosition.anchor
                if (editingPosition.anchor !== editingPosition.cursor) {
                    editor.moveCursorSelection(editingPosition.cursor)
                }
            }
        }
    }

    function cancelRename() {
        if (pendingAction?.kind === "rename") pendingAction = null
        renameDeviceId = ""
        renameText = ""
        submittedName = ""
        renameError = ""
    }

    onControllerChanged: {
        pendingAction = null
        cancelRename()
        syncDevices()
    }
    Component.onCompleted: syncDevices()

    // A change needs a list the server signed within the last minute. The
    // buttons stay put regardless: a change made on an older list first
    // refreshes it quietly, then runs (see run/perform).
    property var pendingAction: null

    function perform(action) {
        if (action.kind === "rename") {
            if (action.id !== panel.renameDeviceId) return false
            // Admission only queues the request. Close the draft when the
            // returned list confirms this device's normalized name.
            panel.submittedName = action.name
            if (panel.controller.rename(action.id, action.name)) return true
            panel.submittedName = ""
            panel.renameError = "rejected"
            return false
        }
        return panel.controller.revoke(action.id, true, panel.controller.confirmationToken)
    }

    function run(action) {
        if (!panel.controller || panel.controller.busy || panel.controller.pending
                || panel.pendingAction || panel.submittedName.length > 0) return false
        if (action.kind === "rename") panel.renameError = ""
        if (panel.controller.fresh) {
            return panel.perform(action)
        }
        panel.pendingAction = action
        if (!panel.controller.refresh()) {
            panel.pendingAction = null
            if (action.kind === "rename") panel.renameError = "refresh"
            return false
        }
        return true
    }

    Connections {
        target: panel.controller
        function onChanged() {
            panel.syncDevices()
            if (!panel.controller || panel.controller.busy) return
            if (panel.pendingAction !== null) {
                const action = panel.pendingAction
                panel.pendingAction = null
                if (panel.controller.fresh && !panel.controller.pending) panel.perform(action)
                else if (action.kind === "rename") panel.renameError = "refresh"
                return
            }
            if (panel.submittedName.length === 0 || panel.controller.pending) return
            const row = panel.shownDevices.find(device => device.id === panel.renameDeviceId)
            if (row && row.name === panel.submittedName) {
                panel.cancelRename()
            } else {
                panel.submittedName = ""
                panel.renameError = "rejected"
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
            id: devicesRepeater
            model: panel.shownDevices

            delegate: ColumnLayout {
                id: row

                required property var modelData
                readonly property bool renaming: panel.renameDeviceId === modelData.id
                property alias renameEditor: renameField

                objectName: "deviceRow_" + modelData.id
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
                    visible: row.renaming
                    spacing: Theme.spacingSmall

                    TextField {
                        id: renameField

                        objectName: "deviceRenameField"
                        Layout.fillWidth: true
                        text: row.renaming ? panel.renameText : ""
                        placeholderText: qsTr("New device name")
                        // Count Unicode scalars after NFC, not UTF-16 code units.
                        // Let the user correct an overlong name instead of clipping it to 32.
                        readonly property string normalized: text.trim().normalize("NFC")
                        // Qt's Array.from counts both UTF-16 units of a supplementary character.
                        readonly property int nameLength: normalized.replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g, "x").length
                        maximumLength: 256
                        readOnly: panel.pendingAction?.kind === "rename" || panel.submittedName.length > 0
                        color: Theme.textPrimary
                        placeholderTextColor: Theme.textSecondary
                        font.pixelSize: Theme.fontBody
                        leftPadding: Theme.spacingMedium
                        rightPadding: Theme.spacingMedium
                        Accessible.name: placeholderText
                        onTextEdited: {
                            panel.renameText = text
                            panel.submittedName = ""
                            panel.renameError = ""
                        }
                        onAccepted: if (saveButton.enabled) saveButton.clicked()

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
                        objectName: "deviceRenameSave"
                        enabled: row.renaming && row.modelData.renameOffered && !panel.controller.busy
                            && !panel.controller.pending && !panel.pendingAction && !renameField.readOnly
                            && renameField.nameLength > 0 && renameField.nameLength <= 32
                        onClicked: panel.run({ "kind": "rename", "id": row.modelData.id,
                                               "name": renameField.normalized })
                    }
                }

                Label {
                    objectName: "deviceRenameError"
                    Layout.fillWidth: true
                    visible: row.renaming && text.length > 0
                    text: {
                        if (renameField.nameLength > 32) return renameField.nameLength + " / 32"
                        if (panel.renameError === "rejected")
                            return qsTranslate("Tui", "Input was rejected. It was not saved.")
                        if (panel.renameError === "refresh" && !panel.controller.message)
                            return qsTranslate("devour::app::ClientDevicesController", "Could not load the device list. Try again.")
                        return ""
                    }
                    wrapMode: Text.WordWrap
                    color: Theme.danger
                    font.pixelSize: Theme.fontCaption
                }

                RowLayout {
                    Layout.fillWidth: true
                    visible: row.modelData.renameOffered || row.modelData.revokeOffered
                    spacing: Theme.spacingTiny

                    AppButton {
                        objectName: "deviceRenameButton"
                        visible: row.modelData.renameOffered
                        enabled: !panel.controller.busy
                        // Outlined, not flat: a flat button had no contour until hovered.
                        text: row.renaming ? qsTr("Cancel") : qsTr("Rename")
                        font.pixelSize: Theme.fontCaption
                        onClicked: {
                            if (row.renaming) {
                                panel.cancelRename()
                            } else {
                                panel.cancelRename()
                                panel.renameText = row.modelData.name
                                panel.renameDeviceId = row.modelData.id
                                renameField.forceActiveFocus()
                            }
                        }
                    }

                    AppButton {
                        objectName: "deviceRevokeButton"
                        visible: row.modelData.revokeOffered
                        enabled: !panel.controller.busy && !panel.controller.pending && !panel.pendingAction
                            && panel.submittedName.length === 0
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
        width: parent && parent.width > 32 ? Math.min(400, parent.width - 32) : 400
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
        width: parent && parent.width > 32 ? Math.min(400, parent.width - 32) : 400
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
