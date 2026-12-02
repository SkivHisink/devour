pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Keep the usual key flow small. Pairing and account-management tools are
// created only when the person explicitly opens Other connection methods.
Page {
    id: page

    required property var applicationController
    property bool rootPage: false
    property string keyText: ""
    property bool attempted: false
    property bool attemptedIdentityReactivation: false
    property bool confirmSignOut: false
    property bool replacingPendingKey: false
    property bool editingKey: false
    property bool addingAccount: false
    // clientRecoverable is an action capability and turns false while busy;
    // keep the pending presentation while its Finish request is in flight.
    property bool completingPending: false

    readonly property bool busy: applicationController.clientLifecycleBusy
    readonly property bool keyPoolAvailable: applicationController.keyPool !== undefined
        && applicationController.keyPool !== null
    readonly property string lifecycleError: applicationController.clientLifecycleError
    readonly property bool demoMode: applicationController.demoMode
    readonly property bool revoked: applicationController.clientLifecycleState === "revoked"
    readonly property bool identityReactivation:
        applicationController.clientLifecycleState === "activation_required"
    readonly property bool apiDiscovery:
        applicationController.clientLifecycleState === "discovery_required"
    readonly property bool enrolled:
        applicationController.clientLifecycleState.startsWith("enrolled")
    readonly property bool recoverable: applicationController.clientRecoverable
    readonly property bool activationPending:
        applicationController.clientNeedsAccessKey || recoverable
    readonly property bool changingKey: !activationPending && enrolled
    readonly property var accounts: applicationController.clientAccounts
    readonly property bool multipleKeys: accounts.length > 0
    readonly property bool addingKey: changingKey && addingAccount
    readonly property bool connected: applicationController.canDisconnect
    readonly property bool canSignOut:
        applicationController.clientCanDeactivate && !connected
    readonly property bool pendingDeactivation:
        applicationController.clientPendingDeactivation === true
    readonly property bool canSwitchKey:
        applicationController.clientCanSwitchAccount && !connected
    readonly property bool keyComplete:
        applicationController.isCompleteAccessKey(keyText)
    readonly property string inputGuidance: {
        const revision = applicationController.translationRevision || 0
        return applicationController.accessKeyInputGuidance(keyText)
    }
    readonly property bool keyRejected:
        applicationController.isAccessKeyInputRejected(keyText)
    readonly property bool pendingView:
        (recoverable || completingPending) && !editingKey && !replacingPendingKey
    readonly property bool activatedView:
        enrolled && !activationPending && !apiDiscovery && !editingKey
    readonly property bool keyInputVisible:
        !demoMode && !pendingView && !activatedView
    readonly property bool offlineImportVisible:
        !demoMode && applicationController.clientLifecycleConfigured
        && !activationPending && !revoked

    readonly property string failureText: {
        if (busy) return ""
        const added = applicationController.clientAccountError
        if (!attempted && !recoverable && added.length === 0
                && lifecycleError !== "client_storage_unavailable") return ""
        if (added.length > 0) {
            return added === "account_limit"
                ? qsTr("This device already holds as many keys as it can. Sign out of one first.")
                : Diagnostics.enrollmentMessage(added, false)
        }
        return Diagnostics.enrollmentMessage(lifecycleError, recoverable)
    }
    readonly property string feedbackText: {
        if (pendingView) {
            return failureText.length > 0
                ? failureText
                : qsTr("Activation unfinished")
        }
        if (failureText.length > 0) return failureText
        if (!keyInputVisible) return ""
        if (keyText.length > 0 && !keyComplete && inputGuidance.length > 0)
            return inputGuidance
        return keyRejected ? qsTr("That key is incomplete or mistyped.") : ""
    }

    signal activated()
    signal backRequested()
    signal savedKeysRequested()

    function submit() {
        if (page.busy || (!page.pendingView && !page.keyComplete)) return
        page.attempted = true
        page.attemptedIdentityReactivation = page.identityReactivation
            || page.attemptedIdentityReactivation
        page.confirmSignOut = false
        if (page.pendingView) {
            page.completingPending = true
            page.applicationController.recoverClient()
            if (!page.busy && !page.recoverable) page.completingPending = false
        } else if (page.addingKey) {
            page.applicationController.addAccessKey(page.keyText)
        } else if (page.changingKey) {
            page.applicationController.replaceAccessKey(page.keyText)
        } else {
            page.applicationController.activateWithAccessKey(page.keyText)
        }
    }

    function enterAnotherKey(clearInput) {
        page.editingKey = true
        page.completingPending = false
        page.attempted = false
        page.attemptedIdentityReactivation = false
        page.confirmSignOut = false
        // Opening/clearing a draft only cancels visible retries. The protected
        // pending operation survives until a submitted key is identified.
        const lifecycleState = page.applicationController.clientLifecycleState
        const unfinishedAttempt = lifecycleState === "enrolling"
            || lifecycleState === "recovery_required"
        const retryingChallenge = !page.enrolled && (page.lifecycleError === "server_unavailable"
            || page.lifecycleError === "request_timeout")
        if ((page.recoverable || page.busy
                || retryingChallenge
                || (clearInput && !page.enrolled && unfinishedAttempt))
                && (!page.replacingPendingKey || !page.busy)) {
            page.replacingPendingKey = true
            page.applicationController.beginNewAccessKey()
        }
        if (clearInput) {
            page.keyText = ""
            keyInput.text = Qt.binding(function() { return page.keyText })
        }
        keyInput.forceActiveFocus()
    }

    function signOut() {
        page.attempted = true
        page.confirmSignOut = false
        page.applicationController.deactivateClient()
    }

    function openOtherMethods() {
        if (otherMethodsLoader.item) otherMethodsLoader.item.open()
        else otherMethodsLoader.active = true
    }

    StackView.onActivated: {
        // The keys stack is created at application startup even while Home
        // is visible. Android must wait for an explicit tap before opening IME.
        if (Qt.platform.os !== "android" && page.keyInputVisible)
            keyInput.forceActiveFocus()
    }

    Connections {
        target: page.applicationController

        function onClientLifecycleChanged() {
            if (!page.busy) page.completingPending = false
            // A newly accepted key may itself need provisioning recovery.
            // Leave draft mode only after our submitted request has finished.
            if (page.attempted && !page.busy && page.recoverable) {
                page.editingKey = false
                page.replacingPendingKey = false
                page.addingAccount = false
            }
            if (page.replacingPendingKey && !page.busy && !page.recoverable) {
                if (page.enrolled) page.editingKey = false
                page.replacingPendingKey = false
            }
            if (page.attempted && !page.busy && page.enrolled
                    && page.lifecycleError === "none"
                    && page.applicationController.clientAccountError.length === 0) {
                page.attempted = false
                page.attemptedIdentityReactivation = false
                page.replacingPendingKey = false
                page.editingKey = false
                page.addingAccount = false
                page.keyText = ""
                keyInput.text = Qt.binding(function() { return page.keyText })
                page.activated()
            }
        }
    }

    background: Rectangle { color: Theme.background }

    header: PageHeader {
        title: page.rootPage ? qsTr("Keys and servers") : qsTr("Access key")
        backVisible: !page.rootPage
        onBackClicked: page.backRequested()
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.leftMargin: Theme.spacingLarge
        anchors.rightMargin: Theme.spacingLarge
        anchors.bottomMargin: Theme.spacingMedium
        spacing: Theme.spacingMedium

        ScrollView {
            id: scroll
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.minimumHeight: Theme.mobilePlatform ? 0 : -1
            clip: true
            contentWidth: availableWidth
            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

            ColumnLayout {
                width: scroll.availableWidth
                spacing: Theme.spacingMedium

                Rectangle {
                    objectName: "activatedKeyCard"
                    Layout.fillWidth: true
                    visible: page.activatedView
                    implicitHeight: currentKeyRow.implicitHeight + Theme.spacingMedium * 2
                    radius: Theme.radiusMedium
                    color: Theme.surfaceElevated
                    border.width: 1
                    border.color: Theme.outline

                    RowLayout {
                        id: currentKeyRow
                        anchors.fill: parent
                        anchors.margins: Theme.spacingMedium
                        spacing: Theme.spacingMedium

                        AppIcon {
                            implicitWidth: 28
                            implicitHeight: 28
                            name: "key"
                            color: Theme.primary
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: Theme.spacingTiny
                            Label {
                                id: activatedLabel
                                Binding { target: activatedLabel.Layout; property: "fillWidth"; value: true; when: Theme.mobilePlatform }
                                text: qsTr("Device activated")
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                            }
                            Label {
                                id: currentKeyMask
                                objectName: "currentKeyMask"
                                Binding { target: currentKeyMask.Layout; property: "fillWidth"; value: true; when: Theme.mobilePlatform }
                                wrapMode: Theme.mobilePlatform ? Text.WrapAnywhere : Text.NoWrap
                                text: "\u2022\u2022\u2022\u2022-\u2022\u2022\u2022\u2022-\u2022\u2022\u2022\u2022-\u2022\u2022\u2022\u2022"
                                color: Theme.textPrimary
                                font.pixelSize: Theme.fontSubtitle
                                font.letterSpacing: 1.2
                                Accessible.name: qsTr("Current access key is hidden")
                            }
                        }
                    }
                }

                Label {
                    objectName: "reactivationExplanation"
                    Layout.fillWidth: true
                    visible: page.enrolled && page.editingKey && !page.addingAccount
                    text: qsTr("The new key will become active. The current key stays available in Other connection methods.")
                    textFormat: Text.PlainText
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }

                TextArea {
                    id: keyInput
                    objectName: "accessKeyField"
                    Layout.fillWidth: true
                    Layout.preferredHeight: Math.max(Theme.controlHeight + 8,
                        contentHeight + topPadding + bottomPadding)
                    visible: page.keyInputVisible
                    enabled: true
                    focusPolicy: Qt.platform.os === "android" ? Qt.ClickFocus : Qt.StrongFocus
                    text: page.keyText
                    placeholderText: qsTr("Paste the access key")
                    textFormat: TextEdit.PlainText
                    wrapMode: TextEdit.WrapAnywhere
                    selectByMouse: true
                    font.family: "monospace"
                    font.pixelSize: Theme.fontSubtitle
                    font.letterSpacing: 1.2
                    horizontalAlignment: TextEdit.AlignHCenter
                    Accessible.name: qsTr("Access key")
                    color: Theme.textPrimary
                    placeholderTextColor: Theme.textSecondary
                    selectionColor: Theme.primary
                    selectedTextColor: Theme.background
                    leftPadding: Theme.spacingMedium
                    rightPadding: keyFieldAction.width + Theme.spacingSmall

                    AbstractButton {
                        id: keyFieldAction
                        readonly property bool clearing: keyInput.length > 0
                        objectName: clearing ? "clearAccessKeyButton" : "pasteAccessKeyButton"
                        anchors.right: parent.right
                        anchors.rightMargin: Theme.spacingTiny
                        anchors.verticalCenter: parent.verticalCenter
                        width: Theme.controlHeight
                        height: Theme.controlHeight
                        enabled: clearing || keyInput.canPaste
                        hoverEnabled: true
                        focusPolicy: Qt.StrongFocus
                        text: clearing ? qsTr("Clear") : qsTr("Paste")
                        Accessible.role: Accessible.Button
                        Accessible.name: text
                        ToolTip.visible: Theme.hoverTooltipsEnabled && hovered
                        ToolTip.delay: 500
                        ToolTip.text: text
                        onClicked: {
                            if (clearing) {
                                page.enterAnotherKey(true)
                            } else {
                                keyInput.forceActiveFocus()
                                keyInput.selectAll()
                                keyInput.pasteAccessKey()
                            }
                        }
                        background: Rectangle {
                            radius: Theme.radiusSmall
                            color: keyFieldAction.down ? Theme.surfaceInteractive
                                : keyFieldAction.hovered ? Theme.surface : "transparent"
                        }
                        contentItem: Item {
                            AppIcon {
                                anchors.centerIn: parent
                                width: 20
                                height: 20
                                name: keyFieldAction.clearing ? "close" : "paste"
                                color: !keyFieldAction.enabled ? Theme.outlineStrong
                                    : keyFieldAction.hovered ? Theme.primary : Theme.textSecondary
                            }
                        }
                    }

                    function synchronizeEditedText() {
                        // Programmatic paste()/cut() do not emit textEdited.
                        // Capture the draft before the controller publishes observation.
                        const draft = text
                        const caretAtEnd = cursorPosition === text.length
                        const caret = cursorPosition
                        page.enterAnotherKey(false)
                        const formatted = page.applicationController
                            .formatAccessKeyInput(draft)
                        page.keyText = formatted
                        page.attempted = false
                        // Preserve the binding when formatting a user edit.
                        // Otherwise later programmatic draft resets leave a
                        // stale populated field with an empty keyText model.
                        text = Qt.binding(function() { return page.keyText })
                        cursorPosition = caretAtEnd ? formatted.length
                            : Math.min(caret, formatted.length)
                    }
                    onTextEdited: synchronizeEditedText()

                    function pasteAccessKey() {
                        paste()
                        synchronizeEditedText()
                    }
                    function submitOnEnter(event) {
                        event.accepted = true
                        if (page.keyComplete && !page.busy) page.submit()
                    }
                    Keys.onReturnPressed: event => keyInput.submitOnEnter(event)
                    Keys.onEnterPressed: event => keyInput.submitOnEnter(event)
                    Keys.onPressed: event => {
                        if (event.matches(StandardKey.Paste)) {
                            keyInput.pasteAccessKey()
                            event.accepted = true
                        }
                    }

                    ContextMenu.menu: AppMenu {
                        objectName: "accessKeyContextMenu"
                        AppMenuItem {
                            text: qsTr("Cut")
                            enabled: keyInput.selectedText.length > 0
                            onTriggered: {
                                keyInput.cut()
                                keyInput.synchronizeEditedText()
                            }
                        }
                        AppMenuItem {
                            text: qsTr("Copy")
                            enabled: keyInput.selectedText.length > 0
                            onTriggered: keyInput.copy()
                        }
                        AppMenuItem {
                            objectName: "pasteAccessKeyMenuItem"
                            text: qsTr("Paste")
                            enabled: keyInput.canPaste
                            onTriggered: keyInput.pasteAccessKey()
                        }
                        AppMenuItem {
                            text: qsTr("Select all")
                            enabled: keyInput.length > 0
                            onTriggered: keyInput.selectAll()
                        }
                        AppMenuItem {
                            objectName: "clearAccessKeyMenuItem"
                            text: qsTr("Clear")
                            onTriggered: page.enterAnotherKey(true)
                        }
                    }

                    background: Rectangle {
                        implicitHeight: Theme.controlHeight + 8
                        radius: Theme.radiusSmall
                        color: Theme.surfaceElevated
                        border.width: 1
                        border.color: page.keyRejected ? Theme.danger
                            : keyInput.activeFocus || page.keyComplete
                              ? Theme.primary : Theme.outline
                    }
                }

                Label {
                    objectName: "accessKeyStatusReason"
                    Layout.fillWidth: true
                    visible: page.feedbackText.length > 0
                    text: page.feedbackText
                    textFormat: Text.PlainText
                    color: page.failureText.length > 0 || page.keyRejected
                        ? Theme.danger : Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                    Accessible.name: text
                }

                AppButton {
                    id: activateButton
                    objectName: "activateButton"
                    Layout.fillWidth: true
                    visible: page.pendingView || page.keyInputVisible
                    text: page.pendingView ? qsTr("Finish activation")
                        : page.addingKey ? qsTr("Add key")
                        : page.enrolled && page.editingKey ? qsTr("Activate again") : qsTr("Activate")
                    enabled: !page.busy
                        && (page.pendingView
                            || (page.keyComplete
                                && (!page.changingKey
                                    || (page.addingKey ? page.canSwitchKey : page.canSignOut))))
                    Accessible.name: text
                    onClicked: page.submit()

                    background: Rectangle {
                        implicitHeight: Theme.controlHeight
                        radius: height / 2
                        color: !activateButton.enabled ? Theme.surfaceElevated
                            : activateButton.down ? Theme.primaryPressed
                            : activateButton.hovered ? Theme.primary : Theme.primaryStrong
                        border.width: 1
                        border.color: activateButton.enabled ? "transparent" : Theme.outline
                    }
                    contentItem: RowLayout {
                        spacing: Theme.spacingSmall
                        Item { Layout.fillWidth: true }
                        BusyIndicator {
                            implicitWidth: 20
                            implicitHeight: 20
                            visible: page.busy
                            running: visible
                        }
                        Label {
                            id: activationActionLabel
                            Binding { target: activationActionLabel.Layout; property: "fillWidth"; value: true; when: Theme.mobilePlatform }
                            text: activateButton.text
                            wrapMode: Theme.mobilePlatform ? Text.Wrap : Text.NoWrap
                            horizontalAlignment: Theme.mobilePlatform ? Text.AlignHCenter : Text.AlignLeft
                            color: activateButton.enabled ? Theme.background : Theme.textSecondary
                            font.pixelSize: Theme.fontLabel
                            font.bold: activateButton.enabled
                        }
                        Item { Layout.fillWidth: true }
                    }
                }

                AppButton {
                    objectName: "resetLocalKeysButton"
                    Layout.fillWidth: true
                    visible: !page.demoMode && page.applicationController.canResetLocalKeys === true
                    enabled: !page.busy
                    text: qsTr("Reset local keys")
                    onClicked: page.applicationController.resetLocalKeys()
                    background: Rectangle {
                        implicitHeight: Theme.controlHeight
                        radius: height / 2
                        color: parent.down || parent.hovered ? Theme.surfaceInteractive : Theme.surfaceElevated
                        border.width: 1
                        border.color: Theme.outline
                    }
                    contentItem: Label {
                        text: parent.text
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontLabel
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }

                AppButton {
                    id: enterAnotherButton
                    objectName: "enterAnotherKeyButton"
                    Layout.fillWidth: true
                    visible: page.pendingView || page.activatedView
                    enabled: !page.activatedView || !page.connected
                    text: page.activatedView
                        ? qsTr("Activate again with another key") : qsTr("Enter another key")
                    onClicked: {
                        page.addingAccount = false
                        page.enterAnotherKey(true)
                    }
                    background: Rectangle {
                        implicitHeight: Theme.controlHeight
                        radius: height / 2
                        color: enterAnotherButton.down || enterAnotherButton.hovered
                            ? Theme.surfaceInteractive : Theme.surfaceElevated
                        border.width: 1
                        border.color: enterAnotherButton.hovered
                            ? Theme.outlineStrong : Theme.outline
                    }
                    contentItem: Text {
                        text: enterAnotherButton.text
                        wrapMode: Theme.mobilePlatform ? Text.Wrap : Text.NoWrap
                        color: enterAnotherButton.enabled ? Theme.textPrimary : Theme.textSecondary
                        font.pixelSize: Theme.fontLabel
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }

                // The tab is the one place for every way in: besides this
                // service's key, other providers' keys and own servers.
                SettingCard {
                    objectName: "savedKeysSetting"
                    Layout.fillWidth: true
                    Layout.topMargin: Theme.spacingMedium
                    visible: page.rootPage && !page.demoMode && page.keyPoolAvailable
                    title: qsTr("Own servers and other services' keys")
                    subtitle: qsTr("Add a key from another VPN service, install a VPN on your own server or connect with a saved key.")
                    actionText: qsTr("OPEN")
                    onActionClicked: page.savedKeysRequested()
                }
            }
        }

        AppButton {
            id: otherMethodsLink
            objectName: "otherConnectionMethodsButton"
            Layout.alignment: Qt.AlignHCenter
            Binding { target: otherMethodsLink.Layout; property: "maximumWidth"; value: otherMethodsLink.parent.width; when: Theme.mobilePlatform }
            visible: !page.demoMode
            flat: true
            text: qsTr("Other connection methods")
            font.pixelSize: Theme.fontCaption
            onClicked: page.openOtherMethods()
            background: Rectangle {
                radius: height / 2
                color: otherMethodsLink.down || otherMethodsLink.hovered
                    ? Theme.surfaceElevated : "transparent"
            }
            contentItem: Text {
                text: otherMethodsLink.text
                wrapMode: Theme.mobilePlatform ? Text.Wrap : Text.NoWrap
                font: otherMethodsLink.font
                color: otherMethodsLink.hovered ? Theme.primary : Theme.textSecondary
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
        }
    }

    Loader {
        id: otherMethodsLoader
        active: false
        onLoaded: item.open()
        sourceComponent: Component {
            Drawer {
                id: methods
                objectName: "otherConnectionMethodsPopup"
                parent: Overlay.overlay
                edge: Qt.BottomEdge
                width: parent ? parent.width : page.width
                height: parent ? Math.min(parent.height * 0.9, 720) : 640
                modal: true
                focus: true
                interactive: false
                padding: 0
                closePolicy: Popup.CloseOnEscape
                onClosed: {
                    page.confirmSignOut = false
                    otherMethodsLoader.active = false
                }
                background: Rectangle {
                    color: Theme.surface
                    topLeftRadius: Theme.radiusXLarge
                    topRightRadius: Theme.radiusXLarge
                    border.color: Theme.outlineStrong
                }

                OfflineProfileDialog {
                    id: offlineProfileDialog
                    applicationController: page.applicationController
                }

                contentItem: ColumnLayout {
                    spacing: 0
                    SheetHeader {
                        Layout.fillWidth: true
                        title: qsTr("Other connection methods")
                        onCloseClicked: methods.close()
                    }
                    ScrollView {
                        id: methodsScroll
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        Layout.minimumHeight: Theme.mobilePlatform ? 0 : -1
                        leftPadding: Theme.spacingLarge
                        rightPadding: Theme.spacingLarge
                        bottomPadding: Theme.spacingLarge
                        clip: true
                        contentWidth: availableWidth
                        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

                        ColumnLayout {
                            width: methodsScroll.availableWidth
                            spacing: Theme.spacingMedium

                            PairingPanel {
                                objectName: "otherMethodsPairingPanel"
                                Layout.fillWidth: true
                                applicationController: page.applicationController
                            }

                            ColumnLayout {
                                objectName: "keyList"
                                Layout.fillWidth: true
                                visible: page.multipleKeys
                                spacing: Theme.spacingTiny
                                Repeater {
                                    model: page.accounts
                                    delegate: RadioDelegate {
                                        id: accountChoice
                                        required property var modelData
                                        objectName: "key_" + modelData.ordinal
                                        Layout.fillWidth: true
                                        text: (modelData.title || "").length > 0
                                            ? modelData.title : qsTr("Key %1").arg(modelData.ordinal)
                                        checked: modelData.active === true
                                        Binding { target: accountChoice; property: "implicitHeight"; value: Math.max(Theme.controlHeight, accountChoice.contentItem.implicitHeight + Theme.spacingSmall * 2); when: Theme.mobilePlatform }
                                        property Item mobileIndicator: Rectangle {
                                            visible: Theme.mobilePlatform
                                            implicitWidth: 24
                                            implicitHeight: 24
                                            x: accountChoice.width - width - accountChoice.rightPadding
                                            y: (accountChoice.height - height) / 2
                                            radius: width / 2
                                            color: "transparent"
                                            border.width: 2
                                            border.color: accountChoice.checked ? Theme.primary : Theme.outlineStrong
                                            Rectangle {
                                                anchors.centerIn: parent
                                                width: 12; height: 12; radius: 6
                                                color: Theme.primary
                                                visible: accountChoice.checked
                                            }
                                        }
                                        Binding { target: accountChoice; property: "indicator"; value: accountChoice.mobileIndicator; when: Theme.mobilePlatform }
                                        property Item mobileContentItem: Label {
                                            visible: Theme.mobilePlatform
                                            text: accountChoice.text
                                            rightPadding: accountChoice.indicator.width + accountChoice.spacing
                                            color: Theme.textPrimary
                                            wrapMode: Text.Wrap
                                        }
                                        Binding { target: accountChoice; property: "contentItem"; value: accountChoice.mobileContentItem; when: Theme.mobilePlatform }
                                        enabled: checked || page.canSwitchKey
                                        onClicked: {
                                            if (modelData.active !== true) {
                                                page.attempted = false
                                                page.confirmSignOut = false
                                                page.applicationController.switchClientAccount(modelData.id)
                                            }
                                        }
                                    }
                                }
                            }

                            NavigationRow {
                                objectName: "addAccountKeyButton"
                                Layout.fillWidth: true
                                visible: page.enrolled
                                text: qsTr("Add key")
                                // A new key replaces the profile under the tunnel: say why it waits.
                                value: page.connected ? qsTr("Disconnect first") : ""
                                enabled: page.canSwitchKey && !page.busy
                                onClicked: {
                                    page.enterAnotherKey(true)
                                    page.addingAccount = true
                                    methods.close()
                                }
                            }

                            NavigationRow {
                                objectName: "offlineProfileButton"
                                Layout.fillWidth: true
                                visible: page.offlineImportVisible
                                text: qsTr("Import connection settings")
                                enabled: page.applicationController.clientCanImportProfile
                                onClicked: offlineProfileDialog.open()
                            }

                            NavigationRow {
                                objectName: "signOutDeviceRow"
                                Layout.fillWidth: true
                                visible: !page.pendingDeactivation
                                    && (page.applicationController.clientCanDeactivate
                                        || page.connected && page.enrolled)
                                enabled: page.canSignOut && !page.busy
                                text: qsTr("Sign this device out")
                                value: page.connected ? qsTr("Disconnect first") : ""
                                danger: true
                                showChevron: false
                                onClicked: page.confirmSignOut = true
                            }

                            ColumnLayout {
                                objectName: "pendingSignOutActions"
                                Layout.fillWidth: true
                                visible: page.pendingDeactivation
                                spacing: Theme.spacingSmall
                                Label {
                                    Layout.fillWidth: true
                                    text: qsTr("Sign-out is unfinished. Finish it or keep this key on the device.")
                                    textFormat: Text.PlainText
                                    wrapMode: Text.WordWrap
                                    color: Theme.textSecondary
                                }
                                AppButton {
                                    objectName: "finishPendingSignOutButton"
                                    Layout.fillWidth: true
                                    text: qsTr("Finish signing out")
                                    enabled: !page.busy && !page.connected
                                    onClicked: {
                                        page.attempted = true
                                        page.applicationController.finishClientDeactivation()
                                    }
                                }
                                AppButton {
                                    objectName: "cancelPendingSignOutButton"
                                    Layout.fillWidth: true
                                    text: qsTr("Keep this key")
                                    enabled: !page.busy && !page.connected
                                    onClicked: page.applicationController.cancelClientDeactivation()
                                }
                            }

                            Label {
                                Layout.fillWidth: true
                                visible: page.confirmSignOut && !page.pendingDeactivation
                                text: qsTr("Sign out? The VPN stops working here until a key is entered again.")
                                wrapMode: Text.WordWrap
                                color: Theme.textSecondary
                            }
                            RowLayout {
                                visible: page.confirmSignOut && !page.pendingDeactivation
                                AppButton {
                                    text: qsTr("Cancel")
                                    onClicked: page.confirmSignOut = false
                                }
                                AppButton {
                                    objectName: "confirmSignOutButton"
                                    text: qsTr("Sign out")
                                    enabled: page.canSignOut && !page.busy
                                    onClicked: page.signOut()
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
