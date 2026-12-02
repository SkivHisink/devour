pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Entry selection as a full page: Automatic, a failover pool, or one fixed
// server. Changes are a draft until Apply; leaving with the back arrow keeps
// the route as it was.
Page {
    id: page

    required property RouteSettings routeSettings
    readonly property var applicationController: routeSettings.applicationController
    readonly property var keyPool: applicationController && applicationController.keyPool !== undefined
        ? applicationController.keyPool : null
    property bool showPool: applicationController && applicationController.poolSourceActive === true
        || routeSettings.entryServers.length === 0
    property bool poolActionRejected: false
    readonly property string poolErrorText: {
        if (!keyPool || keyPool.error.length === 0) return ""
        switch (keyPool.error) {
        case "agent_update_required": return qsTr("Update the VPN service to connect saved keys.")
        case "agent_unavailable": return qsTr("Cannot reach the VPN service. Wait and try again.")
        case "protocol_unavailable": return Theme.mobilePlatform
            ? qsTr("This key's protocol is unavailable on this device. Choose another key.")
            : qsTr("This key's protocol is unavailable on this computer. Choose another key.")
        case "storage_write_failed": return qsTr("The key could not be saved securely. No changes were kept.")
        case "storage_unavailable": return qsTr("Protected key storage is unavailable.")
        case "server_key_limit": return qsTr("A server group can connect with up to 40 keys. Move additional keys to another group.")
        default: return qsTr("The operation was not completed. Disconnect first, wait for cleanup and check the key.")
        }
    }
    // Adding, renaming and installing never touch the live tunnel, so only a
    // running connect/stop/reset blocks them. Connect, delete and source
    // switches still wait until the VPN is disconnected.
    readonly property bool editLocked: applicationController && (applicationController.busy
            || applicationController.stopping || applicationController.poolConnectionPending === true)
        || keyPool && keyPool.busy
    readonly property bool sourceLocked: routeSettings.connectionLocked || editLocked
    readonly property var poolGroups: {
        const groups = []
        const keys = keyPool ? keyPool.keys : []
        for (let index = 0; index < keys.length; ++index) {
            const key = keys[index]
            let group = null
            for (let groupIndex = 0; groupIndex < groups.length; ++groupIndex) {
                if (groups[groupIndex].serverId === key.serverId) group = groups[groupIndex]
            }
            if (group === null) {
                group = { serverId: key.serverId, label: key.serverLabel, keys: [] }
                groups.push(group)
            }
            group.keys.push(key)
        }
        return groups
    }
    function addPoolKey(serverId, label) {
        poolImport.serverId = serverId
        poolImport.serverLabel = label
        poolImport.open()
    }
    function renamePoolItem(id, label, server) {
        renameDialog.itemId = id
        renameDialog.server = server
        renameInput.text = label
        renameDialog.open()
    }

    // Entries of the active signed profile. Empty
    // until a key has been activated; nothing here names a server on its own.
    readonly property var servers: routeSettings.entryServers

    readonly property string currentMode: routeSettings.entryMode
    readonly property var currentPoolCodes: routeSettings.poolCodes
    readonly property string currentServerCode: routeSettings.serverCode

    // The controller confirms protected teardown with the service before it
    // replaces a live tunnel, including when leak blocking is enabled.
    readonly property bool editable: routeSettings.entryChoiceEnabled
        && !(applicationController && applicationController.stopping)

    property string draftMode: "auto"
    property string draftServerCode: ""
    property string query: ""
    property bool applyRejected: false

    // ListModel.setProperty() does not re-evaluate bindings that read the
    // model through get(), so every change bumps this and the count reads it.
    property int selectionRevision: 0

    readonly property int selectedCount: {
        void selectionRevision
        let count = 0
        for (let index = 0; index < serverModel.count; ++index) {
            if (serverModel.get(index).selectable
                    && serverModel.get(index).selected) {
                ++count
            }
        }
        return count
    }

    readonly property bool draftValid:
        draftMode === "auto"
        || (draftMode === "pool" && selectedCount > 0)
        || (draftMode === "server"
            && draftServerCode.length > 0
            && containsCode(servers.map(server => server.code),
                            draftServerCode))

    readonly property string lockReason: {
        if (routeSettings.entryServers.length === 0
                && !routeSettings.ownServersOnly) {
            return ""
        }
        if (routeSettings.planFixesEntry) {
            return qsTr("Automatic - set by your plan")
        }
        if (routeSettings.ownServersOnly) {
            return qsTr("Only your own servers are used. Turn that off on "
                        + "the Connection page to choose entries.")
        }
        if (routeSettings.connectionLocked) {
            return applicationController.routePreferenceError === "protection_reconnect_unsupported"
                ? qsTr("The VPN service has not confirmed a protected reconnect. Try again or disconnect first.")
                : qsTr("While connected, Apply reconnects through the chosen entry points.")
        }
        return ""
    }

    signal backRequested()

    function containsCode(codes, code) {
        for (let index = 0; index < codes.length; ++index) {
            if (codes[index] === code) {
                return true
            }
        }
        return false
    }

    // No saved pool means every entry is in use, so that is what the pool
    // starts from - not an empty list the user has to tick back one by one.
    function initiallySelected(code) {
        return currentPoolCodes.length === 0
            || containsCode(currentPoolCodes, code)
    }

    function setAllSelected(selected) {
        for (let index = 0; index < serverModel.count; ++index) {
            if (serverModel.get(index).selectable) {
                serverModel.setProperty(index, "selected", selected)
            }
        }
        ++selectionRevision
    }

    function toggleSelected(index) {
        serverModel.setProperty(
            index, "selected", !serverModel.get(index).selected)
        ++selectionRevision
    }

    function selectedCodes() {
        const codes = []
        for (let index = 0; index < serverModel.count; ++index) {
            const server = serverModel.get(index)
            if (server.selectable && server.selected) {
                codes.push(server.code)
            }
        }
        return codes
    }

    function rebuildModel() {
        serverModel.clear()
        for (let index = 0; index < servers.length; ++index) {
            const server = servers[index]
            // City only: the tunnel protocol is chosen per connection
            // (Tunnel protocol setting), so listing one here would mislead.
            const details = []
            if (server.city && server.city.length > 0) {
                details.push(server.city)
            }
            serverModel.append({
                "code": server.code,
                "displayName": server.displayName && server.displayName.length > 0
                    ? server.displayName
                    : server.code.toUpperCase(),
                "detail": details.join("  -  "),
                "description": server.description || "",
                "selectable": true,
                "selected": initiallySelected(server.code)
            })
        }
        ++selectionRevision
    }

    function resetDraft() {
        rebuildModel()
        draftMode = currentMode
        draftServerCode = currentServerCode
        query = ""
        applyRejected = false
        searchField.clear()
    }

    function apply() {
        if (!editable || !draftValid) {
            return
        }
        if (routeSettings.applyEntrySelection(
                draftMode, selectedCodes(), draftServerCode)) {
            applyRejected = false
            backRequested()
        } else {
            applyRejected = true
        }
    }

    onServersChanged: rebuildModel()
    Component.onCompleted: resetDraft()

    CustomServerDialog {
        id: poolImport
        keyPool: page.keyPool
    }
    SelfHostedInstallDialog {
        id: selfHostedInstall
        installer: page.keyPool && page.keyPool.installer !== undefined
            ? page.keyPool.installer : null
        sourceLocked: page.editLocked
        storageAvailable: page.keyPool !== null && page.keyPool.available
    }
    Dialog {
        id: renameDialog
        property Item mobileBackground: Rectangle {
            visible: Theme.mobilePlatform
        radius: Theme.radiusLarge
        color: Theme.surface
        border.width: 1
        border.color: Theme.outline
    }
        Binding { target: renameDialog; property: "background"; value: renameDialog.mobileBackground; when: Theme.mobilePlatform }
        property Item mobileHeader: Label {
        visible: Theme.mobilePlatform && (renameDialog.title.length > 0)
        text: renameDialog.title
        leftPadding: Theme.spacingMedium
        rightPadding: Theme.spacingMedium
        topPadding: Theme.spacingMedium
        bottomPadding: Theme.spacingTiny
        color: Theme.textPrimary
        font.pixelSize: Theme.fontSubtitle
        font.bold: true
        wrapMode: Text.WordWrap
    }
        Binding { target: renameDialog; property: "header"; value: renameDialog.mobileHeader; when: Theme.mobilePlatform }
        Binding { target: renameDialog; property: "padding"; value: Theme.spacingMedium; when: Theme.mobilePlatform }
        Binding { target: renameDialog; property: "topPadding"; value: Theme.spacingSmall; when: Theme.mobilePlatform }
        property string itemId: ""
        property bool server: false
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: parent ? Math.min(parent.width - 32, 400) : 400
        modal: true
        title: qsTr("Rename")
        contentItem: ColumnLayout {
            TextField {
                id: renameInput
                objectName: "poolRenameInput"
                Layout.fillWidth: true
                maximumLength: 80
                color: Theme.textPrimary
                placeholderTextColor: Theme.textSecondary
                selectionColor: Theme.primary
                selectedTextColor: Theme.background
                font.pixelSize: Theme.fontBody
                padding: Theme.spacingSmall
                Accessible.name: qsTr("Name")
                background: Rectangle {
                    implicitHeight: Theme.controlHeight
                    radius: Theme.radiusSmall
                    color: Theme.surfaceElevated
                    border.width: 1
                    border.color: renameInput.activeFocus ? Theme.primary : Theme.outline
                }
            }
            RowLayout {
                Layout.fillWidth: true
                AppButton {
                    Layout.fillWidth: true
                    text: qsTr("Cancel")
                    onClicked: renameDialog.close()
                }
                AppButton {
                    objectName: "savePoolRename"
                    Layout.fillWidth: true
                    text: qsTr("Save")
                    enabled: page.keyPool && !page.keyPool.busy && !page.editLocked && renameInput.text.trim().length > 0
                    onClicked: {
                        const accepted = renameDialog.server
                            ? page.keyPool.renameServer(renameDialog.itemId, renameInput.text.trim())
                            : page.keyPool.renameKey(renameDialog.itemId, renameInput.text.trim())
                        if (accepted) renameDialog.close()
                        else page.poolActionRejected = true
                    }
                }
            }
        }
    }

    background: Rectangle {
        color: Theme.background
    }

    header: PageHeader {
        title: qsTr("Entry points")
        subtitle: qsTr("Where your traffic enters the VPN")
        onBackClicked: page.backRequested()
    }

    // Filled from `servers` only.
    ListModel {
        id: serverModel
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.leftMargin: Theme.spacingLarge
        anchors.rightMargin: Theme.spacingLarge
        anchors.bottomMargin: Theme.spacingMedium
        spacing: Theme.spacingMedium

        RowLayout {
            Layout.fillWidth: true
            AppButton {
                objectName: "subscriptionPoolTab"
                Layout.fillWidth: true
                text: qsTr("Subscription")
                flat: page.showPool
                onClicked: page.showPool = false
            }
            AppButton {
                objectName: "savedKeysPoolTab"
                Layout.fillWidth: true
                text: qsTr("Saved keys")
                flat: !page.showPool
                onClicked: page.showPool = true
            }
        }
        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: Theme.spacingMedium
            visible: !page.showPool
            AppButton {
                objectName: "useSubscriptionProfile"
                Layout.fillWidth: true
                visible: page.applicationController && (page.applicationController.poolSourceActive === true
                    || page.keyPool && page.keyPool.keys.length > 0 && !page.applicationController.clientProfileReady)
                text: qsTr("Use subscription")
                enabled: !page.sourceLocked
                onClicked: page.poolActionRejected = !page.applicationController.useOperatorProfile()
            }
        Label {
            objectName: "foreignEntryPremiumPolicy"

            Layout.fillWidth: true
            text: qsTr("Foreign entry points require Premium. Your exit country is chosen separately.")
            color: Theme.textSecondary
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }

        Label {
            objectName: "entrySelectionLock"

            Layout.fillWidth: true
            visible: page.lockReason.length > 0
            text: page.lockReason
            color: Theme.warning
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }

        // Mode switch, drawn as top tabs.
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: Theme.controlHeight + 8
            radius: Theme.radiusMedium
            color: Theme.surface
            border.width: 1
            border.color: Theme.outline

            RowLayout {
                anchors.fill: parent
                anchors.margins: 4
                spacing: 4

                Repeater {
                    model: [
                        { "value": "auto", "label": qsTr("Automatic") },
                        { "value": "pool", "label": qsTr("Pool") },
                        { "value": "server", "label": qsTr("One server") }
                    ]

                    delegate: AbstractButton {
                        id: modeButton

                        required property var modelData

                        readonly property bool current:
                            page.draftMode === modelData.value

                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        enabled: page.editable
                        text: modelData.label
                        hoverEnabled: true
                        Accessible.role: Accessible.PageTab
                        Accessible.name: text
                        Accessible.selected: current
                        onClicked: page.draftMode = modelData.value

                        background: Rectangle {
                            radius: Theme.radiusSmall
                            color: modeButton.current
                                ? Theme.primaryMuted
                                : modeButton.hovered
                                  ? Theme.surfaceElevated
                                  : "transparent"
                            border.width: modeButton.current ? 1 : 0
                            border.color: Theme.primary
                        }

                        contentItem: Text {
                            text: modeButton.text
                            color: modeButton.current
                                ? Theme.primary
                                : Theme.textSecondary
                            opacity: modeButton.enabled ? 1.0 : 0.6
                            font.pixelSize: Theme.fontCaption
                            font.bold: true
                            horizontalAlignment: Text.AlignHCenter
                            verticalAlignment: Text.AlignVCenter
                            elide: Text.ElideRight
                        }
                    }
                }
            }
        }

        Label {
            Layout.fillWidth: true
            visible: page.draftMode === "auto"
            text: qsTr(
                "Devour automatically selects a healthy entry from the signed profile.")
            color: Theme.textSecondary
            font.pixelSize: Theme.fontBody
            wrapMode: Text.WordWrap
        }

        TextField {
            id: searchField
            objectName: "entrySearchInput"

            Layout.fillWidth: true
            visible: page.draftMode !== "auto" && serverModel.count > 0
            placeholderText: qsTr("Search by name, city, or code")
            Accessible.name: placeholderText
            color: Theme.textPrimary
            placeholderTextColor: Theme.textSecondary
            Binding { target: searchField; property: "font.pixelSize"; value: Theme.fontCaption; when: Theme.mobilePlatform }
            Binding { target: searchField; property: "selectionColor"; value: Theme.primary; when: Theme.mobilePlatform }
            Binding { target: searchField; property: "selectedTextColor"; value: Theme.background; when: Theme.mobilePlatform }
            leftPadding: Theme.spacingMedium
            rightPadding: Theme.spacingMedium
            onTextChanged: page.query = text.trim().toLowerCase()

            background: Rectangle {
                implicitHeight: Theme.controlHeight
                radius: height / 2
                color: Theme.surfaceElevated
                border.width: 1
                border.color: searchField.activeFocus
                    ? Theme.primary
                    : Theme.outline
            }
        }

        Label {
            Layout.fillWidth: true
            visible: serverModel.count === 0
            text: qsTr(
                "Entry servers appear after you activate a key. They come "
                + "from the signed profile of your provider.")
            color: Theme.textSecondary
            font.pixelSize: Theme.fontBody
            wrapMode: Text.WordWrap
        }

        RowLayout {
            Layout.fillWidth: true
            visible: !Theme.mobilePlatform && (page.draftMode === "pool" && serverModel.count > 0)
            spacing: Theme.spacingSmall

            Label {
                Layout.fillWidth: true
                text: qsTr("Selected for failover: %1 of %2")
                    .arg(page.selectedCount).arg(serverModel.count)
                color: page.selectedCount > 0
                    ? Theme.primary
                    : Theme.danger
                font.pixelSize: Theme.fontCaption
                font.bold: true
            }

            AppButton {
                text: qsTr("Select all")
                flat: true
                enabled: page.editable
                    && page.selectedCount < serverModel.count
                onClicked: page.setAllSelected(true)
            }

            AppButton {
                text: qsTr("Clear all")
                flat: true
                enabled: page.editable && page.selectedCount > 0
                onClicked: page.setAllSelected(false)
            }
        }

        ColumnLayout {
            objectName: Theme.mobilePlatform ? "entryPoolSelectionActions" : "androidInactive_entryPoolSelectionActions"
            Layout.fillWidth: true
            visible: Theme.mobilePlatform && (page.draftMode === "pool" && serverModel.count > 0)
            spacing: Theme.spacingSmall

            Label {
                objectName: Theme.mobilePlatform ? "entryPoolSelectionCount" : "androidInactive_entryPoolSelectionCount"
                Layout.fillWidth: true
                text: qsTr("Selected for failover: %1 of %2")
                    .arg(page.selectedCount).arg(serverModel.count)
                color: page.selectedCount > 0
                    ? Theme.primary
                    : Theme.danger
                font.pixelSize: Theme.fontCaption
                font.bold: true
                wrapMode: Text.WordWrap
            }

            Flow {
                objectName: Theme.mobilePlatform ? "entryPoolSelectionButtons" : "androidInactive_entryPoolSelectionButtons"
                Layout.fillWidth: true
                spacing: Theme.spacingSmall
                AppButton {
                    objectName: Theme.mobilePlatform ? "selectAllEntries" : "androidInactive_selectAllEntries"
                    width: Math.min(implicitWidth, parent.width)
                    text: qsTr("Select all")
                    flat: true
                    enabled: page.editable
                        && page.selectedCount < serverModel.count
                    onClicked: page.setAllSelected(true)
                }

                AppButton {
                    objectName: Theme.mobilePlatform ? "clearAllEntries" : "androidInactive_clearAllEntries"
                    width: Math.min(implicitWidth, parent.width)
                    text: qsTr("Clear all")
                    flat: true
                    enabled: page.editable && page.selectedCount > 0
                    onClicked: page.setAllSelected(false)
                }
            }
        }

        ListView {
            id: serverList

            Layout.fillWidth: true
            Layout.fillHeight: true
            visible: page.draftMode !== "auto"
            clip: true
            boundsBehavior: Flickable.StopAtBounds
            model: serverModel
            ScrollBar.vertical: ScrollBar {}

            delegate: AbstractButton {
                id: serverRow

                required property int index
                required property string code
                required property string displayName
                required property string detail
                required property string description
                required property bool selectable
                required property bool selected

                readonly property bool matchesQuery:
                    page.query.length === 0
                    || (displayName + " " + code + " " + detail)
                        .toLowerCase().includes(page.query)
                readonly property bool poolMode: page.draftMode === "pool"
                readonly property bool marked: poolMode
                    ? selected
                    : page.draftServerCode === code

                width: ListView.view.width
                height: matchesQuery ? Math.max(60, implicitHeight) : 0
                visible: matchesQuery
                enabled: page.editable && selectable
                hoverEnabled: true
                topPadding: Theme.spacingSmall
                bottomPadding: Theme.spacingSmall
                leftPadding: Theme.spacingSmall
                rightPadding: Theme.spacingSmall
                Accessible.role: poolMode
                    ? Accessible.CheckBox
                    : Accessible.RadioButton
                Accessible.checkable: true
                Accessible.checked: marked
                Accessible.name: poolMode
                    ? qsTr("Include %1 in pool").arg(displayName)
                    : qsTr("Fix entry to %1").arg(displayName)
                Accessible.description: description

                onClicked: {
                    if (poolMode) {
                        page.toggleSelected(index)
                    } else {
                        page.draftServerCode = code
                    }
                }

                background: Rectangle {
                    color: serverRow.down
                        ? Theme.surfaceInteractive
                        : serverRow.hovered && serverRow.enabled
                          ? Theme.surface
                          : "transparent"

                    Rectangle {
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.bottom: parent.bottom
                        height: 1
                        color: Theme.outline
                    }
                }

                contentItem: RowLayout {
                    spacing: Theme.spacingMedium
                    opacity: serverRow.enabled ? 1.0 : 0.6

                    // Check box in pool mode, radio in single-server mode.
                    Rectangle {
                        implicitWidth: 22
                        implicitHeight: 22
                        radius: serverRow.poolMode ? 6 : 11
                        color: serverRow.marked && serverRow.poolMode
                            ? Theme.primary
                            : "transparent"
                        border.width: 2
                        border.color: serverRow.marked
                            ? Theme.primary
                            : Theme.outlineStrong

                        AppIcon {
                            anchors.centerIn: parent
                            width: 16
                            height: 16
                            visible: serverRow.marked && serverRow.poolMode
                            name: "check"
                            strokeWidth: 2.6
                            color: Theme.background
                        }

                        Rectangle {
                            anchors.centerIn: parent
                            width: 10
                            height: 10
                            radius: 5
                            visible: serverRow.marked && !serverRow.poolMode
                            color: Theme.primary
                        }
                    }

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 2

                        Label {
                            objectName: "entryServerName"
                            Layout.fillWidth: true
                            text: serverRow.displayName
                            color: Theme.textPrimary
                            font.pixelSize: Theme.fontLabel
                            font.bold: serverRow.marked
                            wrapMode: Text.Wrap
                        }

                        Label {
                            Layout.fillWidth: true
                            visible: serverRow.detail.length > 0
                            text: serverRow.detail
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontCaption
                            wrapMode: Text.WordWrap
                        }

                        Label {
                            objectName: "entryServerDescription"
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            visible: text.length > 0
                            text: serverRow.description
                            textFormat: Text.PlainText
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontCaption
                            elide: Text.ElideRight
                        }
                    }
                }
            }
        }

        Label {
            objectName: "entrySelectionRejected"

            Layout.fillWidth: true
            visible: page.applyRejected
            text: {
                switch (page.applicationController ? page.applicationController.routePreferenceError : "") {
                case "no_eligible_candidate":
                    return qsTr("These entry points do not offer the chosen protocol. Choose other entries or set the protocol to automatic.")
                case "protection_reconnect_unsupported":
                    return qsTr("The VPN service has not confirmed a protected reconnect. Try again or disconnect first.")
                default:
                    return qsTr("This selection was not accepted for the current "
                                + "signed profile.")
                }
            }
            color: Theme.danger
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }

        AppButton {
            id: applyButton

            objectName: "applyEntrySelection"

            Layout.fillWidth: true
            text: qsTr("Apply")
            enabled: page.editable && page.draftValid
            Accessible.name: qsTr("Apply entry selection")
            onClicked: page.apply()

            background: Rectangle {
                implicitHeight: Theme.controlHeight + 8
                radius: height / 2
                color: !applyButton.enabled
                    ? Theme.surfaceElevated
                    : applyButton.down
                      ? Theme.primaryPressed
                      : applyButton.hovered
                        ? Theme.primary
                        : Theme.primaryStrong
                border.width: 1
                border.color: applyButton.enabled
                    ? "transparent"
                    : Theme.outline
            }

            contentItem: Text {
                text: applyButton.text
                color: applyButton.enabled
                    ? Theme.background
                    : Theme.textSecondary
                font.pixelSize: Theme.fontLabel
                font.bold: applyButton.enabled
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
        }

        // In Automatic mode the list is hidden: keep Apply right under the
        // explanation instead of pinned to the bottom of an empty page.
        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true
            visible: page.draftMode === "auto"
        }
        }

        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            visible: page.showPool
            spacing: Theme.spacingSmall
            Label {
                Layout.fillWidth: true
                text: qsTr("Each saved server has its own entry and exit. Failover uses only keys in that server group.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            AppButton {
                objectName: "addSavedPoolKey"
                Layout.fillWidth: true
                text: qsTr("Add a VPN key")
                enabled: page.keyPool && page.keyPool.available && !page.keyPool.busy && !page.editLocked
                onClicked: page.addPoolKey("", "")
            }
            AppButton {
                objectName: "installSavedPoolServer"
                Layout.fillWidth: true
                visible: !Theme.mobilePlatform || selfHostedInstall.installer !== null
                text: qsTr("Install on my server")
                enabled: selfHostedInstall.installer !== null && page.keyPool.available
                    && !page.editLocked
                onClicked: selfHostedInstall.open()
            }
            Label {
                objectName: "poolActionError"
                Layout.fillWidth: true
                visible: page.poolActionRejected || page.keyPool && page.keyPool.error.length > 0
                text: page.poolErrorText.length > 0 ? page.poolErrorText
                    : qsTr("The operation was not completed. Disconnect first, wait for cleanup and check the key.")
                color: Theme.danger
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            Label {
                Layout.fillWidth: true
                visible: !page.keyPool || !page.keyPool.available
                text: qsTr("Protected key storage is unavailable.")
                color: Theme.warning
                wrapMode: Text.WordWrap
            }
            Label {
                objectName: "emptyKeyPool"
                Layout.fillWidth: true
                visible: page.poolGroups.length === 0 && page.keyPool && page.keyPool.available
                text: qsTr("No saved keys yet. Add a key by pasting it, choosing a file or opening a QR image.")
                color: Theme.textSecondary
                wrapMode: Text.WordWrap
            }
            ScrollView {
                id: poolScroll
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                contentWidth: availableWidth
                ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                ColumnLayout {
                    width: poolScroll.availableWidth
                    spacing: Theme.spacingMedium
                    Repeater {
                        model: page.poolGroups
                        delegate: Rectangle {
                            id: groupCard
                            required property var modelData
                            Layout.fillWidth: true
                            implicitHeight: groupContent.implicitHeight + Theme.spacingSmall * 2
                            radius: Theme.radiusMedium
                            color: Theme.surface
                            border.color: Theme.outline
                            ColumnLayout {
                                id: groupContent
                                anchors.left: parent.left
                                anchors.right: parent.right
                                anchors.top: parent.top
                                anchors.margins: Theme.spacingSmall
                                spacing: Theme.spacingSmall
                                Label {
                                    objectName: "poolServerLabel"
                                    Layout.fillWidth: true
                                    text: groupCard.modelData.label
                                    textFormat: Text.PlainText
                                    color: Theme.textPrimary
                                    font.bold: true
                                    wrapMode: Text.WrapAnywhere
                                }
                                RowLayout {
                                    visible: !Theme.mobilePlatform
                                    Layout.fillWidth: true
                                    AppButton {
                                        Layout.fillWidth: true
                                        text: qsTr("Add key")
                                        flat: true
                                        enabled: page.keyPool && !page.keyPool.busy && !page.editLocked
                                        onClicked: page.addPoolKey(groupCard.modelData.serverId, groupCard.modelData.label)
                                    }
                                    AppButton {
                                        Layout.fillWidth: true
                                        text: qsTr("Rename")
                                        flat: true
                                        enabled: page.keyPool && !page.keyPool.busy && !page.editLocked
                                        onClicked: page.renamePoolItem(groupCard.modelData.serverId, groupCard.modelData.label, true)
                                    }
                                    AppButton {
                                        Layout.fillWidth: true
                                        text: qsTr("Delete")
                                        flat: true
                                        enabled: !page.sourceLocked
                                        onClicked: page.poolActionRejected = !page.applicationController.removePoolServer(groupCard.modelData.serverId)
                                    }
                                }

                                Flow {
                                    visible: Theme.mobilePlatform
                                    Layout.fillWidth: true
                                    spacing: Theme.spacingSmall
                                    AppButton {
                                        width: Math.min(implicitWidth, parent.width)
                                        text: qsTr("Add key")
                                        flat: true
                                        enabled: page.keyPool && !page.keyPool.busy && !page.editLocked
                                        onClicked: page.addPoolKey(groupCard.modelData.serverId, groupCard.modelData.label)
                                    }
                                    AppButton {
                                        width: Math.min(implicitWidth, parent.width)
                                        text: qsTr("Rename")
                                        flat: true
                                        enabled: page.keyPool && !page.keyPool.busy && !page.editLocked
                                        onClicked: page.renamePoolItem(groupCard.modelData.serverId, groupCard.modelData.label, true)
                                    }
                                    AppButton {
                                        width: Math.min(implicitWidth, parent.width)
                                        text: qsTr("Delete")
                                        flat: true
                                        enabled: !page.sourceLocked
                                        onClicked: page.poolActionRejected = !page.applicationController.removePoolServer(groupCard.modelData.serverId)
                                    }
                                }
                                Repeater {
                                    model: groupCard.modelData.keys
                                    delegate: ColumnLayout {
                                        id: keyRow
                                        required property var modelData
                                        Layout.fillWidth: true
                                        spacing: 2
                                        Label {
                                            objectName: "savedPoolKeyLabel"
                                            Layout.fillWidth: true
                                            text: keyRow.modelData.label + " · " + keyRow.modelData.protocol
                                            textFormat: Text.PlainText
                                            color: Theme.textPrimary
                                            font.pixelSize: Theme.fontCaption
                                            wrapMode: Text.WrapAnywhere
                                        }
                                        RowLayout {
                                            visible: !Theme.mobilePlatform
                                            Layout.fillWidth: true
                                            AppButton {
                                                objectName: !Theme.mobilePlatform ? "connectSavedPoolKey" : "desktopInactive_connectSavedPoolKey"
                                                Layout.fillWidth: true
                                                text: qsTr("Connect")
                                                enabled: !page.sourceLocked
                                                onClicked: page.poolActionRejected = !page.applicationController.connectPoolKey(keyRow.modelData.keyId)
                                            }
                                            AppButton {
                                                Layout.fillWidth: true
                                                text: qsTr("Rename")
                                                flat: true
                                                enabled: page.keyPool && !page.keyPool.busy && !page.editLocked
                                                onClicked: page.renamePoolItem(keyRow.modelData.keyId, keyRow.modelData.label, false)
                                            }
                                            AppButton {
                                                Layout.fillWidth: true
                                                text: qsTr("Delete")
                                                flat: true
                                                enabled: !page.sourceLocked
                                                onClicked: page.poolActionRejected = !page.applicationController.removePoolKey(keyRow.modelData.keyId)
                                            }
                                        }

                                        Flow {
                                            visible: Theme.mobilePlatform
                                            Layout.fillWidth: true
                                            spacing: Theme.spacingSmall
                                            AppButton {
                                                objectName: Theme.mobilePlatform ? "connectSavedPoolKey" : "androidInactive_connectSavedPoolKey"
                                                width: Math.min(implicitWidth, parent.width)
                                                text: qsTr("Connect")
                                                enabled: !page.sourceLocked
                                                onClicked: page.poolActionRejected = !page.applicationController.connectPoolKey(keyRow.modelData.keyId)
                                            }
                                            AppButton {
                                                width: Math.min(implicitWidth, parent.width)
                                                text: qsTr("Rename")
                                                flat: true
                                                enabled: page.keyPool && !page.keyPool.busy && !page.editLocked
                                                onClicked: page.renamePoolItem(keyRow.modelData.keyId, keyRow.modelData.label, false)
                                            }
                                            AppButton {
                                                width: Math.min(implicitWidth, parent.width)
                                                text: qsTr("Delete")
                                                flat: true
                                                enabled: !page.sourceLocked
                                                onClicked: page.poolActionRejected = !page.applicationController.removePoolKey(keyRow.modelData.keyId)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
