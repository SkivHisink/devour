pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Settings of the application itself: how it starts, its language, the
// diagnostic log, and the reset that removes everything it keeps.
Page {
    id: page

    required property var applicationController
    // AppPreferences; null where the platform has none (mobile), in which
    // case only the reset is offered.
    property var preferences: null
    // Inactive draft owner, independent from the active site policy.
    property var splitDrafts: null
    property bool applicationDraftResetFailed: false
    readonly property bool resetBusy: applicationController.applicationResetBusy === true
    readonly property string resetError: applicationController.applicationResetError || ""

    readonly property bool hasPreferences: preferences !== null
    // The language alone also exists on Android (androidLanguagePreference).
    property var languagePreference: preferences !== null ? preferences
        : (typeof androidLanguagePreference !== "undefined" ? androidLanguagePreference : null)
    readonly property bool hasLanguagePreference: languagePreference !== null
    readonly property bool desktopPlatform:
        Qt.platform.os !== "android" && Qt.platform.os !== "ios"
    property var androidLog: typeof androidDiagnostics !== "undefined" ? androidDiagnostics : null
    readonly property var protection: applicationController.protectionController
    readonly property bool linuxProtectionPreferenceAvailable: Qt.platform.os === "linux"
        && page.hasPreferences && typeof page.preferences.linuxKillSwitch === "boolean"
    readonly property bool protectionNeedsAttention: !!protection && protection.recoveryRequired === true
    readonly property bool protectionRecoveryBusy: applicationController.protectionRecoveryBusy === true
    readonly property string protectionRecoveryStatus: applicationController.protectionRecoveryMessage || ""
    readonly property bool showProtectionRecoveryResult: protectionRecoveryStatus.length > 0
        && (!protectionActionAttempted || protectionRecoveryAttempted)
    property bool protectionReleaseConsent: false
    property string protectionConsentRevision: ""
    property bool protectionActionAttempted: false
    property bool protectionActionRejected: false
    property bool protectionRecoveryAttempted: false

    function showProtectionSection() {
        const flickable = scroll.contentItem
        flickable.contentY = Math.min(protectionPanel.y, Math.max(0, flickable.contentHeight - flickable.height))
    }

    Connections {
        target: page.protection
        function onChanged() {
            if (!page.protectionNeedsAttention
                    || page.protectionConsentRevision !== page.protection.consentRevision) {
                page.protectionReleaseConsent = false
                page.protectionConsentRevision = page.protection.consentRevision
            }
        }
    }

    signal backRequested()

    Connections {
        target: page.applicationController
        ignoreUnknownSignals: true
        function onApplicationResetChanged() {
            if (!page.resetBusy) {
                page.applicationDraftResetFailed = page.resetError === "split_drafts"
                if (page.resetError.length === 0) page.confirmReset = false
            }
        }
    }

    property bool confirmReset: false

    // The device list is fetched when the page first opens and again only
    // when the last fetch is older than five minutes: leaving and reopening
    // the page changes nothing on the server. An operator without device
    // management never answers with a list, so its card stays hidden.
    Component.onCompleted: {
        const devices = page.applicationController.devicesController
        if (devices) {
            devices.refreshIfOlderThan(300)
        }
    }

    background: Rectangle {
        color: Theme.background
    }

    header: PageHeader {
        title: qsTr("Application")
        onBackClicked: page.backRequested()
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

            DevicesPanel {
                Layout.fillWidth: true
                Layout.margins: Theme.spacingLarge
                visible: (page.applicationController.clientLifecycleState.startsWith("enrolled")
                    || page.applicationController.clientProfileReady)
                    && controller !== null && controller.offered
                controller: page.applicationController.devicesController
            }

            ToggleRow {
                objectName: "launchAtSignInRow"

                Layout.fillWidth: true
                visible: page.hasPreferences
                    && page.desktopPlatform
                    && page.preferences.launchAtSignInAvailable
                text: qsTr("Launch at sign-in")
                description: qsTr("Start the app every time you sign in")
                checked: page.hasPreferences && page.preferences.launchAtSignIn
                onToggledByUser: function(checked) {
                    page.preferences.launchAtSignIn = checked
                }
            }

            Label {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                visible: page.hasPreferences && page.preferences.launchAtSignInBlocked === true
                text: Qt.platform.os === "windows"
                    ? qsTr("Turned off in Windows Startup apps.")
                    : qsTr("Turned off in desktop autostart settings.")
                wrapMode: Text.Wrap
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
            }

            Label {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                visible: page.hasPreferences && page.preferences.launchAtSignInError === true
                text: qsTr("Could not change launch at sign-in.")
                wrapMode: Text.Wrap
                color: Theme.danger
                font.pixelSize: Theme.fontCaption
            }

            ToggleRow {
                objectName: "connectOnStartRow"

                Layout.fillWidth: true
                visible: page.hasPreferences
                text: qsTr("Connect on start")
                description: qsTr("Connect to the VPN as soon as the app "
                                  + "starts")
                checked: page.hasPreferences && page.preferences.connectOnStart
                onToggledByUser: function(checked) {
                    page.preferences.connectOnStart = checked
                }
            }

            ToggleRow {
                objectName: "startInTrayRow"

                Layout.fillWidth: true
                visible: page.hasPreferences
                    && page.desktopPlatform
                    && page.preferences.launchAtSignInAvailable
                enabled: page.hasPreferences && page.preferences.launchAtSignIn
                text: qsTr("Start minimized")
                description: qsTr("Stay in the notification area when started "
                                  + "at sign-in (needs Launch at sign-in)")
                checked: page.hasPreferences && page.preferences.startInTray
                onToggledByUser: function(checked) {
                    page.preferences.startInTray = checked
                }
            }

            Label {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.topMargin: Theme.spacingLarge
                Layout.bottomMargin: Theme.spacingTiny
                visible: page.hasLanguagePreference
                objectName: "languageSectionLabel"
                text: qsTr("LANGUAGE")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                font.bold: true
                font.letterSpacing: Theme.letterSpacingWide
            }

            AppComboBox {
                id: languageChoice
                objectName: "languageComboBox"

                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                visible: page.hasLanguagePreference
                readonly property var languageCodes: ["", "ru", "en", "de", "fr", "hi", "zh", "es"]
                model: [
                    { "code": "", "label": qsTr("System language") },
                    { "code": "ru", "label": "Русский" },
                    { "code": "en", "label": "English" },
                    { "code": "de", "label": "Deutsch" },
                    { "code": "fr", "label": "Français" },
                    { "code": "hi", "label": "हिन्दी" },
                    { "code": "zh", "label": "简体中文" },
                    { "code": "es", "label": "Español" }
                ]
                textRole: "label"
                valueRole: "code"
                // indexOfValue() is not usable in a binding: evaluated before
                // the model exists it returns -1 and never re-evaluates, which
                // left the field blank. Look the code up in a plain list.
                function languageIndex() {
                    // count: re-evaluate when retranslation replaces the model.
                    if (!page.hasLanguagePreference || languageChoice.count === 0) return -1
                    const index = languageCodes.indexOf(page.languagePreference.language || "")
                    return index >= 0 ? index : 0
                }
                currentIndex: languageIndex()
                // "System language" alone hides which language is in use:
                // name it, e.g. "System language (Русский)".
                displayText: {
                    if (currentIndex !== 0 || !page.hasLanguagePreference) return currentText
                    const effective = languageCodes.indexOf(page.languagePreference.effectiveLanguage || "")
                    return effective > 0 && effective < count
                        ? qsTr("System language") + " (" + model[effective].label + ")" : currentText
                }
                Accessible.name: qsTr("LANGUAGE")
                onActivated: function(index) {
                    if (page.hasLanguagePreference) {
                        page.languagePreference.language = languageCodes[index]
                    }
                    // Selection and retranslation can both update the model.
                    // Keep following preferences after user interaction/reset.
                    currentIndex = Qt.binding(function() { return languageChoice.languageIndex() })
                }
            }

            Label {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.topMargin: Theme.spacingLarge
                Layout.bottomMargin: Theme.spacingTiny
                text: qsTr("DIAGNOSTICS")
                visible: page.desktopPlatform
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                font.bold: true
                font.letterSpacing: Theme.letterSpacingWide
            }

            ToggleRow {
                objectName: "diagnosticsLogToggle"

                Layout.fillWidth: true
                visible: page.hasPreferences
                    && page.applicationController.diagnosticsState !== "not_enabled"
                text: qsTr("Diagnostic log")
                description: {
                    switch (page.applicationController.diagnosticsState) {
                    case "active":
                        return qsTr("Recorded on this computer, without keys or addresses.")
                    case "incomplete":
                        return qsTr("Recorded on this computer; some events were dropped.")
                    case "disabled":
                        return qsTr("Off. Turn it on if support asks for a log.")
                    default:
                        return qsTr("Unavailable - check local storage.")
                    }
                }
                checked: page.hasPreferences && page.preferences.diagnosticsEnabled === true
                onToggledByUser: function(checked) {
                    page.preferences.diagnosticsEnabled = checked
                }
            }

            NavigationRow {
                objectName: "diagnosticsLogRow"

                Layout.fillWidth: true
                iconName: "info"
                visible: page.desktopPlatform
                text: qsTr("Open the log folder")
                enabled: page.hasPreferences
                    && page.preferences.diagnosticsFolder.length > 0
                    && page.applicationController.diagnosticsState !== "not_enabled"
                onClicked: Qt.openUrlExternally(page.preferences.diagnosticsFolder)
            }

            NavigationRow {
                objectName: "androidDiagnosticLogRow"
                Layout.fillWidth: true
                visible: !page.desktopPlatform && page.androidLog !== null
                iconName: "info"
                text: qsTr("View diagnostic log")
                value: qsTr("Recorded on this device, without keys or addresses.")
                onClicked: { page.androidLog.refresh(); androidLogDialog.open() }
            }

            SettingCard {
                id: protectionPanel
                objectName: "protectionPanel"
                visible: page.desktopPlatform
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.topMargin: Theme.spacingMedium
                Layout.bottomMargin: Theme.spacingMedium
                title: qsTr("Connection protection")

                Label {
                    objectName: "protectionStatusLabel"
                    Layout.fillWidth: true
                    visible: !page.linuxProtectionPreferenceAvailable || page.protectionNeedsAttention
                    text: page.protectionNeedsAttention ? qsTr("The connection needs attention.")
                        : page.protection && page.protection.phase === "paused_open"
                          ? qsTr("VPN is paused.")
                        : page.protection && page.protection.mode === "strict"
                          ? qsTr("Protection stays on after disconnecting.")
                        : !page.protection || page.protection.mode === "no_blocking"
                          ? qsTr("Internet blocking is off.")
                          : qsTr("Protection is enabled while using the VPN.")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontBody
                    wrapMode: Text.WordWrap
                }

                ProtectionModeChoice {
                    objectName: "protectionModeChoice"
                    Layout.fillWidth: true
                    visible: !page.linuxProtectionPreferenceAvailable
                    controller: page.protection
                }

                ToggleRow {
                    objectName: "linuxKillSwitch"
                    Layout.fillWidth: true
                    visible: page.linuxProtectionPreferenceAvailable
                    text: qsTr("Kill switch")
                    description: qsTr("Block internet traffic if the VPN drops. Applies on the next connection.")
                    checked: page.hasPreferences && page.preferences.linuxKillSwitch === true
                    onToggledByUser: function(checked) {
                        page.preferences.linuxKillSwitch = checked
                    }
                }

                AppButton {
                    objectName: "resumeProtectionButton"
                    visible: page.protection && page.protection.phase === "paused_open"
                    enabled: page.protection && page.protection.resumeAllowed
                    text: qsTr("Resume VPN")
                    onClicked: page.protection.requestResume()
                }

                ColumnLayout {
                    objectName: "protectionRecoveryActions"
                    Layout.fillWidth: true
                    visible: page.protectionNeedsAttention
                    spacing: Theme.spacingSmall

                    AppButton {
                        objectName: "reattachProtectionButton"
                        visible: page.protection && page.protection.reattachAllowed
                        enabled: visible && !page.protection.busy && !page.protectionRecoveryBusy
                        text: qsTr("Restore VPN control")
                        onClicked: {
                            page.protectionActionAttempted = true
                            page.protectionRecoveryAttempted = false
                            page.protectionActionRejected = !page.protection.requestReattach()
                        }
                    }
                    CheckBox {
                        objectName: "releaseProtectionConsent"
                        text: qsTr("Allow internet without the VPN")
                        checked: page.protectionReleaseConsent
                        enabled: page.protection && !page.protection.busy && !page.protectionRecoveryBusy
                        onClicked: page.protectionReleaseConsent = checked
                    }
                    AppButton {
                        objectName: "protectionRecoveryButton"
                        text: qsTr("Restore internet access")
                        enabled: page.protectionReleaseConsent && page.protection
                            && !page.protection.busy && !page.protectionRecoveryBusy
                            && (page.protection.releaseAllowed || !page.protection.available)
                        onClicked: {
                            page.protectionReleaseConsent = false
                            page.protectionActionAttempted = true
                            page.protectionRecoveryAttempted = true
                            page.protectionActionRejected = !page.applicationController.recoverOwnedProtection()
                        }
                    }
                    Label {
                        objectName: "protectionActionError"
                        Layout.fillWidth: true
                        visible: page.protectionActionAttempted && page.protection
                            && !page.protection.busy && !page.protectionRecoveryBusy
                            && (!page.protectionRecoveryAttempted || page.protectionRecoveryStatus.length === 0)
                            && (page.protectionActionRejected || page.protection.errorMessage.length > 0)
                        text: qsTr("Could not restore the connection. Try again.")
                        color: Theme.warning
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    visible: page.protectionRecoveryBusy || page.showProtectionRecoveryResult

                    BusyIndicator {
                        objectName: "protectionRecoveryProgress"
                        Layout.preferredWidth: 24
                        Layout.preferredHeight: 24
                        visible: running
                        running: page.protectionRecoveryBusy
                    }
                    Label {
                        objectName: "protectionRecoveryResult"
                        Layout.fillWidth: true
                        visible: page.showProtectionRecoveryResult
                        text: page.protectionRecoveryStatus
                        textFormat: Text.PlainText
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                }
            }

            NavigationRow {
                objectName: "checkForUpdatesRow"

                property var updates: page.applicationController.updateDiscoveryController ?? null

                Layout.fillWidth: true
                visible: (updates?.checkState ?? "").length > 0
                iconName: "refresh"
                text: qsTr("Check for updates")
                value: {
                    switch (updates?.checkState ?? "") {
                    case "checking": return qsTr("Checking for updates")
                    case "current": return qsTr("Version %1 is the latest").arg(updates.installedVersion)
                    case "available": return qsTr("Version %1 is available").arg(updates.version)
                    case "failed": return qsTr("Could not check for updates. Try again.")
                    }
                    return qsTr("Installed version: %1").arg(updates?.installedVersion ?? "")
                }
                enabled: updates?.canCheck === true
                showChevron: false
                onClicked: updates.checkNow()
            }

            UpdateNotice {
                Layout.fillWidth: true
                Layout.margins: Theme.spacingLarge
                controller: page.applicationController.updateDiscoveryController ?? null
            }

            UpdatePanel {
                objectName: "updatePanel"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.topMargin: Theme.spacingMedium
                Layout.bottomMargin: Theme.spacingMedium
                controller: page.applicationController.updateController
                visible: page.desktopPlatform && controller && (controller.version.length > 0 || controller.busy)
            }

            NavigationRow {
                objectName: "resetApplicationRow"

                Layout.fillWidth: true
                Layout.topMargin: Theme.spacingMedium
                iconName: "trash"
                text: qsTr("Reset settings and remove all data")
                value: page.resetBusy ? (Theme.mobilePlatform ? qsTr("Resetting...") : qsTr("Resetting…")) : qsTr("Signs this device out and restores the defaults")
                enabled: !page.resetBusy
                danger: true
                showChevron: false
                separatorVisible: !page.confirmReset
                onClicked: {
                    page.applicationDraftResetFailed = false
                    page.confirmReset = true
                }
            }

            ColumnLayout {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                visible: page.confirmReset
                spacing: Theme.spacingSmall

                Label {
                    Layout.fillWidth: true
                    text: qsTr("Reset? This device is signed out of its key "
                               + "and every setting returns to its default.")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: Theme.spacingSmall

                    AppButton {
                        Layout.fillWidth: true
                        text: qsTr("Cancel")
                        flat: true
                        enabled: !page.resetBusy
                        onClicked: page.confirmReset = false
                    }

                    AppButton {
                        id: confirmResetButton
                        Layout.fillWidth: true

                        objectName: "confirmResetButton"

                        text: qsTr("Reset")
                        danger: true
                        font.bold: true
                        enabled: !page.resetBusy
                        onClicked: {
                            page.applicationDraftResetFailed = false
                            page.applicationController.resetApplicationData(page.splitDrafts, page.preferences)
                        }
                    }
                }
            }

            Label {
                objectName: "applicationResetError"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                visible: page.resetError.length > 0 && !page.applicationDraftResetFailed
                text: {
                    switch (page.resetError) {
                    case "key_catalog": return qsTr("Saved keys could not be removed. Reset is incomplete. Try again.")
                    case "operator_signout": return qsTr("This device could not be signed out. Reset is incomplete. Try again.")
                    case "disconnect_failed": return qsTr("The connection could not be stopped. Reset is incomplete. Try again.")
                    case "work_pending": return qsTr("An operation is still finishing. Reset is incomplete. Wait and try again.")
                    default: return qsTr("Settings could not be removed. Reset is incomplete. Try again.")
                    }
                }
                color: Theme.danger
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }

            Label {
                objectName: "applicationDraftResetError"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                visible: page.applicationDraftResetFailed
                text: qsTr("Could not clear the split tunneling drafts. Settings were not reset. Try again.")
                color: Theme.danger
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }

            Item {
                Layout.fillWidth: true
                implicitHeight: Theme.spacingLarge
            }
        }
    }

    AppDialog {
        id: androidLogDialog
        objectName: "androidDiagnosticLogDialog"
        parent: Overlay.overlay
        modal: true
        focus: true
        x: parent ? (parent.width - width) / 2 : 0
        y: parent ? (parent.height - height) / 2 : 0
        width: parent ? Math.min(560, parent.width - Theme.spacingMedium * 2) : 379
        height: parent ? Math.min(760, parent.height - Theme.spacingMedium * 2) : 680
        title: qsTr("Diagnostic log")
        standardButtons: Dialog.Close
        contentItem: ColumnLayout {
            spacing: Theme.spacingSmall
            ScrollView {
                id: androidLogScroll
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.minimumHeight: 0
                clip: true
                contentWidth: availableWidth
                ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                TextArea {
                    objectName: "androidDiagnosticLogText"
                    width: androidLogScroll.availableWidth
                    text: page.androidLog ? page.androidLog.snapshot : ""
                    readOnly: true
                    selectByMouse: true
                    textFormat: TextEdit.PlainText
                    wrapMode: TextEdit.WrapAnywhere
                    color: Theme.textPrimary
                    selectionColor: Theme.primary
                    selectedTextColor: Theme.background
                    font.family: "monospace"
                    font.pixelSize: Theme.fontCaption
                    background: Rectangle { color: Theme.surfaceElevated; radius: Theme.radiusSmall }
                }
            }
            RowLayout {
                Layout.fillWidth: true
                AppButton {
                    Layout.fillWidth: true
                    text: qsTr("Refresh")
                    onClicked: if (page.androidLog) page.androidLog.refresh()
                }
                AppButton {
                    objectName: "shareAndroidDiagnosticLog"
                    Layout.fillWidth: true
                    text: qsTr("Share")
                    onClicked: if (page.androidLog) page.androidLog.share()
                }
            }
        }
    }
}
