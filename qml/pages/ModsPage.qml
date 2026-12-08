pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Dialogs
import QtQuick.Layouts
import Devour

Page {
    id: page

    required property var mods
    property var zapret: null
    signal backRequested()

    readonly property var installedRows: {
        const installed = mods.installed
        if (search.terms.length === 0) return installed
        return installed.filter(mod => search.matches([mod.name, mod.repository, mod.version]))
    }

    background: Rectangle { color: Theme.background }
    header: PageHeader {
        title: qsTr("Mods")
        onBackClicked: page.backRequested()
    }

    FolderDialog {
        id: zapretFolderDialog
        objectName: "zapretFolderDialog"
        title: qsTr("Choose the local Zapret folder")
        onAccepted: if (page.zapret) page.zapret.chooseDirectory(selectedFolder)
    }

    AppDialog {
        id: profileEditor
        objectName: "zapretProfileEditor"
        property string editingId: ""
        property string saveError: ""
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(page.width - 2 * Theme.spacingMedium, 560)
        height: Math.min(page.height - 2 * Theme.spacingMedium, 466)
        modal: true
        title: editingId.length > 0 ? qsTr("Edit Zapret profile") : qsTr("New Zapret profile")
        onOpened: profileName.forceActiveFocus()

        function edit(profileId: string, name: string, sourceId: string): void {
            editingId = profileId
            profileName.text = name
            profileArguments.text = sourceId.length > 0 ? page.zapret.profileArgumentsText(sourceId) : ""
            saveError = ""
            open()
        }

        contentItem: ColumnLayout {
            spacing: Theme.spacingSmall
            Label {
                text: qsTr("Profile name")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
            }
            TextField {
                id: profileName
                objectName: "zapretProfileName"
                Layout.fillWidth: true
                Accessible.name: qsTr("Profile name")
                color: Theme.textPrimary
                selectionColor: Theme.primary
                selectedTextColor: Theme.background
                font.pixelSize: Theme.fontLabel
                padding: Theme.spacingSmall
                selectByMouse: true
                onTextEdited: profileEditor.saveError = ""
                background: Rectangle {
                    implicitHeight: Theme.controlHeight
                    radius: Theme.radiusSmall
                    color: Theme.surfaceElevated
                    border.width: 1
                    border.color: profileName.activeFocus ? Theme.primary : Theme.outline
                }
            }
            Label {
                text: qsTr("winws arguments")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
            }
            ScrollView {
                Layout.fillWidth: true
                Layout.fillHeight: true
                contentWidth: availableWidth
                clip: true
                TextArea {
                    id: profileArguments
                    objectName: "zapretProfileArguments"
                    Accessible.name: qsTr("winws arguments")
                    color: Theme.textPrimary
                    selectionColor: Theme.primary
                    selectedTextColor: Theme.background
                    font.family: "monospace"
                    font.pixelSize: Theme.fontBody
                    textFormat: TextEdit.PlainText
                    wrapMode: TextEdit.WrapAnywhere
                    onTextChanged: profileEditor.saveError = ""
                    background: Rectangle {
                        radius: Theme.radiusSmall
                        color: Theme.surfaceElevated
                        border.width: 1
                        border.color: profileArguments.activeFocus ? Theme.primary : Theme.outline
                    }
                }
            }
            Label {
                Layout.fillWidth: true
                visible: text.length > 0
                text: profileEditor.saveError
                color: Theme.danger
                wrapMode: Text.WordWrap
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                AppButton {
                    text: qsTr("Cancel")
                    onClicked: profileEditor.close()
                }
                AppButton {
                    objectName: "saveZapretProfileButton"
                    text: qsTr("Save profile")
                    highlighted: true
                    enabled: !!page.zapret && !page.zapret.busy
                        && profileName.text.trim().length > 0 && profileArguments.text.trim().length > 0
                    onClicked: {
                        if (page.zapret.saveCustomProfile(
                                profileEditor.editingId, profileName.text, profileArguments.text)) {
                            profileEditor.close()
                            return
                        }
                        profileEditor.saveError = page.zapretErrorText(page.zapret.error)
                            || qsTr("Devour could not save this profile.")
                    }
                }
            }
        }
    }

    AppDialog {
        id: zapretCheckSetup
        objectName: "zapretCheckSetup"
        property string saveError: ""
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(page.width - 2 * Theme.spacingMedium, 480)
        modal: true
        title: qsTr("HTTPS connection check")
        onOpened: checkAddress.forceActiveFocus()

        function edit(): void {
            checkAddress.text = page.zapret.checkUrl
            saveError = ""
            open()
        }

        function save(): void {
            if (page.zapret.setCheckUrl(checkAddress.text)) {
                close()
                return
            }
            saveError = page.zapret.error === "storage" ? page.zapretErrorText("storage")
                : qsTr("Enter an HTTPS address without credentials or a fragment.")
        }

        contentItem: ColumnLayout {
            spacing: Theme.spacingSmall
            Label {
                Layout.fillWidth: true
                text: qsTr("Devour uses this address to check the connection and compare profiles. Clear it to turn off checks.")
                color: Theme.textSecondary
                wrapMode: Text.WordWrap
            }
            TextField {
                id: checkAddress
                objectName: "zapretCheckAddress"
                Layout.fillWidth: true
                Accessible.name: qsTr("HTTPS check address")
                placeholderText: "https://"
                inputMethodHints: Qt.ImhUrlCharactersOnly | Qt.ImhNoPredictiveText
                color: Theme.textPrimary
                placeholderTextColor: Theme.textSecondary
                selectionColor: Theme.primary
                selectedTextColor: Theme.background
                font.pixelSize: Theme.fontLabel
                padding: Theme.spacingSmall
                selectByMouse: true
                onTextChanged: zapretCheckSetup.saveError = ""
                onAccepted: if (saveCheckAddress.enabled) zapretCheckSetup.save()
                background: Rectangle {
                    implicitHeight: Theme.controlHeight
                    radius: Theme.radiusSmall
                    color: Theme.surfaceElevated
                    border.width: 1
                    border.color: checkAddress.activeFocus ? Theme.primary : Theme.outline
                }
            }
            Label {
                objectName: "zapretCheckSetupError"
                Layout.fillWidth: true
                visible: text.length > 0
                text: zapretCheckSetup.saveError
                color: Theme.danger
                wrapMode: Text.WordWrap
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                AppButton {
                    text: qsTr("Cancel")
                    onClicked: zapretCheckSetup.close()
                }
                AppButton {
                    id: saveCheckAddress
                    objectName: "saveZapretCheckAddressButton"
                    text: qsTr("Save")
                    highlighted: true
                    enabled: !!page.zapret && !page.zapret.busy
                    onClicked: zapretCheckSetup.save()
                }
            }
        }
    }

    function zapretErrorText(code: string): string {
        switch (code) {
        case "directory": return qsTr("Choose the unpacked Zapret folder that contains bin/winws.exe.")
        case "profile": return qsTr("Choose a supported Zapret config.")
        case "configuration": return qsTr("This Zapret config could not be loaded.")
        case "elevation_cancelled": return qsTr("The Windows permission prompt was cancelled.")
        case "already_running": return qsTr("Zapret is already running. Stop the other instance before starting it from Devour.")
        case "launch": return qsTr("Zapret could not start.")
        case "stop": return qsTr("Zapret could not stop.")
        case "profile_name": return qsTr("Enter a valid, unique profile name.")
        case "profile_limit": return qsTr("The custom profile limit has been reached.")
        case "switch_restored": return qsTr("The new profile could not start. The previous profile was restored.")
        case "switch_failed": return qsTr("Zapret could not switch profiles and is now stopped.")
        case "storage": return qsTr("Devour could not save your Zapret settings.")
        default: return ""
        }
    }

    function zapretCheckText(state: string, statusCode: int, samples: int, successes: int, target: int): string {
        switch (state) {
        case "idle": return qsTr("HTTPS check pending")
        case "checking": return qsTr("Checking HTTPS · %1/%2 complete").arg(samples).arg(target)
        case "reachable": return qsTr("HTTPS stable · %1/%2 succeeded").arg(successes).arg(target)
        case "intermittent": return qsTr("HTTPS intermittent · %1/%2 succeeded").arg(successes).arg(target)
        case "http_error": return qsTr("HTTPS · %1/%2 succeeded · HTTP %3").arg(successes).arg(target).arg(statusCode)
        case "unreachable": return qsTr("Site unavailable · %1/%2 succeeded").arg(successes).arg(target)
        default: return qsTr("HTTPS check is off")
        }
    }

    function zapretTuningText(state: string, successes: int, target: int): string {
        switch (state) {
        case "selected": return qsTr("Profile applied · %1/%2 checks passed").arg(successes).arg(target)
        case "no_winner": return qsTr("No profile passed enough checks.")
        case "cancelled": return qsTr("Profile search cancelled.")
        case "failed": return qsTr("Profile search could not finish.")
        default: return ""
        }
    }

    ScrollView {
        id: scroll
        anchors.fill: parent
        clip: true
        contentWidth: availableWidth

        ColumnLayout {
            width: scroll.availableWidth
            spacing: Theme.spacingSmall

            Label {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.topMargin: Theme.spacingMedium
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                text: qsTr("GitHub repository URL")
                wrapMode: Text.WordWrap
            }
            TextField {
                id: urlField
                objectName: "modRepositoryUrl"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                placeholderText: "https://github.com/owner/repo"
                Accessible.name: qsTr("GitHub repository URL")
                color: Theme.textPrimary
                placeholderTextColor: Theme.textSecondary
                selectionColor: Theme.primary
                selectedTextColor: Theme.background
                font.pixelSize: Theme.fontLabel
                leftPadding: Theme.spacingMedium
                rightPadding: Theme.spacingMedium
                inputMethodHints: Qt.ImhUrlCharactersOnly | Qt.ImhNoPredictiveText
                maximumLength: 180
                enabled: !page.mods.busy
                selectByMouse: true
                onAccepted: if (install.enabled) page.mods.install(text)
                background: Rectangle {
                    implicitHeight: Theme.controlHeight
                    radius: Theme.radiusSmall
                    color: Theme.surfaceElevated
                    border.width: 1
                    border.color: urlField.activeFocus ? Theme.primary : Theme.outline
                }
            }
            AppButton {
                id: install
                objectName: "installGitHubMod"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                text: page.mods.busy ? qsTr("Downloading…") : qsTr("Install or update mod")
                enabled: !page.mods.busy && urlField.text.trim().length > 0
                onClicked: page.mods.install(urlField.text)
            }
            Label {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                color: Theme.danger
                wrapMode: Text.WordWrap
                visible: text.length > 0
                text: {
                    switch (page.mods.error) {
                    case "url": return qsTr("Enter the HTTPS URL of a GitHub repository.")
                    case "missing": return qsTr("The public repository or devour-mod.json could not be found.")
                    case "access": return qsTr("GitHub refused the request or the rate limit was reached.")
                    case "download": return qsTr("The mod could not be downloaded from GitHub.")
                    case "manifest": return qsTr("This repository has an invalid or unsupported Devour mod manifest.")
                    case "limit": return qsTr("Remove a mod before installing another one.")
                    case "storage": return qsTr("Devour could not read or save your installed mods.")
                    case "zapret_already_installed": return qsTr("Remove the installed Zapret mod before installing another one.")
                    default: return ""
                    }
                }
            }
            AppSearchField {
                id: search
                objectName: "installedModsSearch"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.topMargin: Theme.spacingMedium
                visible: page.mods.installed.length > 0
                placeholderText: qsTr("Search installed mods")
            }
            Label {
                objectName: "installedModsEmptyState"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                color: Theme.textSecondary
                wrapMode: Text.WordWrap
                visible: page.installedRows.length === 0
                text: page.mods.installed.length === 0 ? qsTr("No mods installed") : qsTr("No matching mods")
            }
            Repeater {
                model: page.installedRows
                delegate: ColumnLayout {
                    id: installedMod
                    required property var modelData
                    readonly property bool providesMcp: modelData.providesMcp === true
                    readonly property bool providesZapret: modelData.providesZapret === true
                    readonly property bool active: providesMcp && page.mods.agentAvailable
                        && page.mods.mcpProvider === modelData.repository
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    RowLayout {
                        Layout.fillWidth: true
                        ColumnLayout {
                            Layout.fillWidth: true
                            Label {
                                Layout.fillWidth: true
                                text: installedMod.modelData.name
                                textFormat: Text.PlainText
                                color: Theme.textPrimary
                                wrapMode: Text.WrapAnywhere
                            }
                            Label {
                                Layout.fillWidth: true
                                text: "%1 · %2 · %3".arg(installedMod.modelData.repository)
                                    .arg(installedMod.modelData.version).arg(installedMod.modelData.revision.slice(0, 8))
                                textFormat: Text.PlainText
                                color: Theme.textSecondary
                                wrapMode: Text.WrapAnywhere
                            }
                            Label {
                                Layout.fillWidth: true
                                visible: installedMod.providesMcp
                                text: !page.mods.agentAvailable
                                    ? qsTr("The local agent bridge could not start.")
                                    : installedMod.active ? qsTr("MCP enabled · devour-cli mcp") : qsTr("MCP server")
                                color: Theme.textSecondary
                                wrapMode: Text.WordWrap
                            }
                        }
                        AppSwitch {
                            objectName: "mcpModSwitch"
                            visible: installedMod.providesMcp
                            checked: installedMod.active
                            enabled: page.mods.agentAvailable && !page.mods.busy
                            Accessible.name: qsTr("Enable MCP for %1").arg(installedMod.modelData.name)
                            onClicked: {
                                page.mods.setMcpProvider(installedMod.modelData.repository, checked)
                                checked = Qt.binding(() => installedMod.active)
                            }
                        }
                        AppButton {
                            objectName: installedMod.providesZapret ? "zapretRemoveModButton" : ""
                            text: qsTr("Remove")
                            flat: true
                            enabled: !page.mods.busy && !(installedMod.providesZapret && page.zapret
                                && (page.zapret.running || page.zapret.busy))
                            onClicked: page.mods.remove(installedMod.modelData.repository)
                        }
                    }
                    Loader {
                        Layout.fillWidth: true
                        active: installedMod.providesZapret
                        visible: active
                        sourceComponent: zapretControls
                    }
                }
            }
        }
    }

    Component {
        id: zapretControls

        SettingCard {
            id: zapretCard
            objectName: "zapretModCard"
            title: qsTr("Zapret config")
            subtitle: !supported ? qsTr("Zapret is available on Windows.")
                : tuning ? qsTr("Checking profile %1 of %2").arg(page.zapret.tuningIndex).arg(page.zapret.tuningTotal)
                : runtimeBusy ? qsTr("Updating Zapret…")
                : running ? qsTr("Zapret is running.") : qsTr("Zapret is stopped.")
            accented: running

            readonly property bool supported: !!page.zapret && page.zapret.supported
            readonly property bool running: supported && page.zapret.running
            readonly property bool tuning: supported && page.zapret.tuning
            readonly property bool runtimeBusy: supported && page.zapret.busy
            readonly property bool actionBusy: tuning || runtimeBusy || page.mods.busy
            readonly property string directory: supported ? page.zapret.directory : ""
            readonly property var profiles: supported ? page.zapret.profileOptions : []
            readonly property int profileIndex: supported
                ? profiles.findIndex(profile => profile.id === page.zapret.selectedProfile) : -1
            readonly property var selectedOption: profileIndex >= 0 ? profiles[profileIndex] : null
            readonly property string activeName: {
                if (!running) return ""
                const active = profiles.find(profile => profile.id === page.zapret.activeProfile)
                return active ? active.name : ""
            }

            AppButton {
                objectName: "chooseZapretFolderButton"
                Layout.fillWidth: true
                visible: zapretCard.supported
                text: qsTr("Choose Zapret folder")
                enabled: !zapretCard.running && !zapretCard.actionBusy
                onClicked: zapretFolderDialog.open()
            }
            Label {
                Layout.fillWidth: true
                visible: text.length > 0
                text: zapretCard.directory
                textFormat: Text.PlainText
                color: Theme.textSecondary
                wrapMode: Text.WrapAnywhere
                maximumLineCount: 2
                elide: Text.ElideRight
            }
            Label {
                objectName: "zapretActiveProfile"
                Layout.fillWidth: true
                visible: zapretCard.activeName.length > 0
                text: qsTr("Active profile · %1").arg(zapretCard.activeName)
                textFormat: Text.PlainText
                color: Theme.textPrimary
                wrapMode: Text.WordWrap
            }
            RowLayout {
                Layout.fillWidth: true
                visible: zapretCard.supported
                Label {
                    objectName: "zapretCheckStatus"
                    Layout.fillWidth: true
                    text: zapretCard.supported
                        ? page.zapretCheckText(page.zapret.checkState, page.zapret.checkStatusCode,
                            page.zapret.checkSamples, page.zapret.checkSuccesses, page.zapret.checkSampleTarget) : ""
                    color: !zapretCard.supported ? Theme.textSecondary
                        : page.zapret.checkState === "reachable" ? Theme.primary
                        : page.zapret.checkState === "intermittent" || page.zapret.checkState === "http_error"
                            || page.zapret.checkState === "unreachable"
                            ? Theme.warning : Theme.textSecondary
                    wrapMode: Text.WordWrap
                }
                AppButton {
                    objectName: "configureZapretCheckButton"
                    text: qsTr("Configure check")
                    flat: true
                    enabled: !zapretCard.actionBusy
                    onClicked: zapretCheckSetup.edit()
                }
            }
            AppComboBox {
                id: zapretConfig
                objectName: "zapretConfigSelector"
                Layout.fillWidth: true
                visible: zapretCard.supported && zapretCard.profiles.length > 0
                enabled: !zapretCard.actionBusy
                model: zapretCard.profiles
                textRole: "name"
                valueRole: "id"
                Binding { target: zapretConfig.contentItem; property: "textFormat"; value: Text.PlainText }
                currentIndex: zapretCard.profileIndex
                displayText: currentIndex < 0 ? qsTr("Choose a config") : currentText
                Accessible.name: qsTr("Zapret config")
                onActivated: function(index) {
                    page.zapret.selectProfile(zapretConfig.valueAt(index))
                    zapretConfig.currentIndex = Qt.binding(() => zapretCard.profileIndex)
                }
            }
            AppButton {
                objectName: "applyZapretProfileButton"
                Layout.fillWidth: true
                visible: zapretCard.running
                enabled: zapretCard.running && !zapretCard.actionBusy && page.zapret.applyPending
                text: qsTr("Apply profile")
                highlighted: true
                onClicked: page.zapret.applyProfile()
            }
            RowLayout {
                Layout.fillWidth: true
                visible: zapretCard.supported && zapretCard.directory.length > 0
                AppButton {
                    objectName: "newZapretProfileButton"
                    Layout.fillWidth: true
                    text: qsTr("New profile")
                    enabled: !zapretCard.actionBusy
                    onClicked: profileEditor.edit("", "", page.zapret.selectedProfile)
                }
                AppButton {
                    objectName: "editZapretProfileButton"
                    Layout.fillWidth: true
                    text: qsTr("Edit profile")
                    visible: !!zapretCard.selectedOption && zapretCard.selectedOption.custom
                    enabled: !zapretCard.actionBusy
                    onClicked: profileEditor.edit(zapretCard.selectedOption.id, zapretCard.selectedOption.name,
                        zapretCard.selectedOption.id)
                }
            }
            Label {
                Layout.fillWidth: true
                visible: zapretCard.directory.length > 0 && zapretCard.profiles.length === 0
                text: qsTr("No supported configs found in this folder.")
                color: Theme.textSecondary
                wrapMode: Text.WordWrap
            }
            Label {
                objectName: "zapretErrorText"
                Layout.fillWidth: true
                visible: text.length > 0
                text: zapretCard.supported ? page.zapretErrorText(page.zapret.error) : ""
                color: Theme.danger
                wrapMode: Text.WordWrap
            }
            RowLayout {
                Layout.fillWidth: true
                visible: zapretCard.supported
                AppButton {
                    objectName: "startZapretButton"
                    Layout.fillWidth: true
                    visible: !zapretCard.running && !zapretCard.tuning
                    text: qsTr("Start Zapret")
                    enabled: zapretCard.profileIndex >= 0 && !zapretCard.actionBusy
                    highlighted: true
                    onClicked: page.zapret.start()
                }
                AppButton {
                    objectName: "stopZapretButton"
                    Layout.fillWidth: true
                    visible: zapretCard.running && !zapretCard.tuning
                    text: qsTr("Stop Zapret")
                    enabled: !zapretCard.actionBusy
                    onClicked: page.zapret.stop()
                }
                AppButton {
                    objectName: "zapretTuneButton"
                    Layout.fillWidth: true
                    visible: zapretConfig.visible
                    enabled: zapretCard.supported
                        && (zapretCard.tuning || (!zapretCard.actionBusy && page.zapret.canTune))
                    text: zapretCard.tuning ? qsTr("Cancel profile search") : qsTr("Find stable profile")
                    onClicked: {
                        if (zapretCard.tuning) page.zapret.cancelTuning()
                        else page.zapret.tuneProfiles()
                    }
                }
            }
            Label {
                objectName: "zapretTuningStatus"
                Layout.fillWidth: true
                visible: zapretConfig.visible && text.length > 0
                text: !zapretCard.supported || zapretCard.tuning ? ""
                    : page.zapret.checkUrl.length === 0 ? qsTr("Set an HTTPS address to compare profiles.")
                    : page.zapret.tuningRequiresAdmin ? qsTr("Run Devour as administrator to compare profiles.")
                    : page.zapretTuningText(page.zapret.tuningState, page.zapret.tuningBestSuccesses,
                        page.zapret.checkSampleTarget)
                color: Theme.textSecondary
                wrapMode: Text.WordWrap
            }
        }
    }
}
