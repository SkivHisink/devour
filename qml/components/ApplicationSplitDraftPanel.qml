pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Dialogs
import QtQuick.Layouts
import Devour

// The controller admits active policy changes through the local VPN service.
ColumnLayout {
    id: panel

    property var draft: null
    property var controller: null
    property bool connected: false
    readonly property bool listLocked: connected && controller !== null && controller.applicationsEnabled
    readonly property bool routingAvailable: controller !== null && controller.applicationRoutingAvailable === true
    property string errorCode: ""
    readonly property bool editable: draft !== null && draft.editable === true
    readonly property bool mutationPending: draft !== null && draft.mutationPending === true
    readonly property bool validDraft: editable && !mutationPending && !listLocked && !draft.invalidStoredDraft
    readonly property var unavailableEntries: visible && draft ? draft.unavailableEntries : []
    spacing: Theme.spacingSmall

    function addFromField() {
        if (!validDraft) return
        errorCode = draft.addExecutable(pathInput.text)
        if (errorCode.length === 0) pathInput.text = ""
    }

    // Saved paths compare without letter case, as Windows does.
    function hasEntry(path) {
        if (draft === null || path === undefined) return false
        const wanted = String(path).toLowerCase()
        return draft.entries.some(function(entry) { return entry.toLowerCase() === wanted })
    }

    function openRunningPrograms() {
        if (!validDraft) return
        errorCode = ""
        runningPrograms.filter = ""
        runningPrograms.choices = draft.runningApplications()
        runningPrograms.open()
    }

    function errorText(code) {
        switch (code) {
        case "invalid":
            return qsTr("Enter a full local .exe path without arguments, wildcards or environment variables.")
        case "duplicate":
            return qsTr("This application is already in the list.")
        case "limit":
            return qsTr("The list is full (100 applications). Remove an application first.")
        case "storage":
            return qsTr("Could not save application settings. Try again.")
        case "corrupt":
            return qsTr("The saved application list cannot be read. Clear the list to start again.")
        case "conflict":
            return qsTr("Turn off the opposite site or application mode first.")
        case "capability":
            return qsTr("Update the VPN service to use application routing.")
        case "admission":
            return qsTr("The VPN service did not accept the application policy. Try again.")
        case "disconnect":
            return qsTr("Disconnect VPN before changing this mode.")
        case "protocol":
            return qsTr("Choose WireGuard, AmneziaWG, Hysteria 2, VLESS, VMess, Trojan or Shadowsocks to use application routing.")
        default:
            return code.length > 0 ? qsTr("Could not change the application policy.") : ""
        }
    }

    Label {
        Layout.fillWidth: true
        text: qsTr("Applications")
        color: Theme.textPrimary
        font.pixelSize: Theme.fontLabel
        font.bold: true
        wrapMode: Text.WordWrap
    }

    Label {
        objectName: "applicationSplitRoutingNotice"
        Layout.fillWidth: true
        text: panel.routingAvailable
            ? qsTr("Exact executable paths are matched by Xray. In VPN-only mode a site or an application match uses the VPN.")
            : qsTr("Application routing is unavailable for this connection with the current VPN service. Choose a supported protocol or update the VPN service.")
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }

    Label {
        Layout.fillWidth: true
        visible: !panel.editable
        text: qsTr("Application lists are available on Windows only.")
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }

    Label {
        objectName: "applicationSplitInvalidNotice"
        Layout.fillWidth: true
        visible: panel.editable && panel.draft.invalidStoredDraft
        text: panel.errorText("corrupt")
        color: Theme.danger
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }

    Label {
        objectName: "applicationSplitDisconnectNotice"
        Layout.fillWidth: true
        visible: panel.listLocked
        text: qsTr("Disconnect VPN to change the application list.")
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }

    Label {
        Layout.fillWidth: true
        text: qsTr("Application direction")
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }

    AppComboBox {
        id: modeChoice
        objectName: "applicationSplitDraftMode"
        Layout.fillWidth: true
        // Reserve space for translated choices on narrow windows.
        implicitHeight: Math.max(Theme.controlHeight, contentItem.implicitHeight + 20)
        enabled: panel.validDraft
        model: [qsTr("Listed apps bypass the VPN"), qsTr("Only listed apps use the VPN")]
        currentIndex: panel.draft && panel.draft.mode === "include" ? 1 : 0
        Accessible.name: qsTr("Application direction")
        onActivated: function(index) {
            panel.errorCode = panel.draft.setMode(index === 1 ? "include" : "exclude")
            currentIndex = Qt.binding(function() { return panel.draft && panel.draft.mode === "include" ? 1 : 0 })
        }
    }

    ToggleRow {
        id: applicationsToggle
        objectName: "applicationSplitToggle"
        Layout.fillWidth: true
        leftPadding: 0
        rightPadding: 0
        text: qsTr("Application routing")
        description: qsTr("While VPN is down, applications that require it are blocked. Other applications keep their normal connection.")
        enabled: !panel.mutationPending && panel.controller !== null && (panel.routingAvailable || panel.controller.applicationsEnabled)
        checked: panel.controller !== null && panel.controller.applicationsEnabled
        onClicked: {
            panel.errorCode = panel.controller.requestApplicationsEnabled(checked)
            checked = Qt.binding(function() { return panel.controller !== null && panel.controller.applicationsEnabled })
        }
    }

    AppButton {
        objectName: "applicationSplitReleaseButton"
        Layout.fillWidth: true
        visible: panel.controller !== null && panel.controller.applicationsRecoveryNeeded
        enabled: !panel.mutationPending
        text: qsTr("Turn off application routing")
        onClicked: panel.errorCode = panel.controller.requestApplicationsEnabled(false)
    }

    Label {
        objectName: "applicationSplitPathHint"
        Layout.fillWidth: true
        text: qsTr("Choose a program with Browse… or from the running programs, or enter its full .exe path. Add helper programs separately. Store apps are not supported yet.")
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }

    AppButton {
        objectName: "applicationSplitBrowseButton"
        Layout.fillWidth: true
        text: qsTr("Browse…")
        enabled: panel.validDraft
        onClicked: {
            panel.errorCode = ""
            programFile.open()
        }
    }

    AppButton {
        objectName: "applicationSplitRunningButton"
        Layout.fillWidth: true
        text: qsTr("Running programs")
        enabled: panel.validDraft
        onClicked: panel.openRunningPrograms()
    }

    TextField {
        id: pathInput
        objectName: "applicationSplitPathField"
        Layout.fillWidth: true
        enabled: panel.validDraft
        maximumLength: 1025
        placeholderText: "C:\\Apps\\Browser\\browser.exe"
        Accessible.name: qsTr("Application executable path")
        color: Theme.textPrimary
        placeholderTextColor: Theme.textSecondary
        selectionColor: Theme.primary
        selectedTextColor: Theme.background
        font.pixelSize: Theme.fontLabel
        leftPadding: Theme.spacingMedium
        rightPadding: Theme.spacingMedium
        onTextEdited: panel.errorCode = ""
        onAccepted: panel.addFromField()
        background: Rectangle {
            implicitHeight: Theme.controlHeight
            radius: height / 2
            color: Theme.surfaceElevated
            border.width: 1
            border.color: pathInput.activeFocus ? Theme.primary : Theme.outline
        }
    }

    AppButton {
        objectName: "applicationSplitAddButton"
        Layout.fillWidth: true
        text: qsTr("Save to app list")
        enabled: panel.validDraft && pathInput.text.length > 0
        onClicked: panel.addFromField()
    }

    Label {
        objectName: "applicationSplitError"
        Layout.fillWidth: true
        visible: text.length > 0
        text: panel.errorText(panel.errorCode)
        color: Theme.danger
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }

    Label {
        objectName: "applicationSplitCount"
        Layout.fillWidth: true
        text: qsTr("Saved applications: %1").arg(panel.draft ? panel.draft.entries.length : 0)
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }

    Repeater {
        model: panel.draft ? panel.draft.entries : []
        delegate: RowLayout {
            id: appRow
            required property string modelData
            required property int index
            Layout.fillWidth: true
            spacing: Theme.spacingSmall

            ColumnLayout {
                Layout.fillWidth: true
                spacing: Theme.spacingSmall

                Label {
                    Layout.fillWidth: true
                    text: appRow.modelData
                    textFormat: Text.PlainText
                    wrapMode: Text.WrapAnywhere
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontCaption
                }

                Label {
                    objectName: "applicationSplitUnavailable" + appRow.index
                    Layout.fillWidth: true
                    visible: !!panel.unavailableEntries && panel.unavailableEntries.indexOf(appRow.modelData) >= 0
                    text: qsTr("Executable unavailable. This application is skipped.")
                    color: Theme.danger
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }
            }

            AppButton {
                objectName: "applicationSplitRemove" + appRow.index
                text: "×"
                flat: true
                enabled: panel.validDraft
                Accessible.name: qsTr("Remove %1").arg(appRow.modelData)
                onClicked: panel.errorCode = panel.draft.removeEntry(appRow.index)
            }
        }
    }

    AppButton {
        objectName: "applicationSplitClearButton"
        Layout.fillWidth: true
        enabled: panel.editable && !panel.mutationPending && !panel.listLocked && (panel.draft.entries.length > 0
            || panel.draft.mode !== "exclude" || panel.draft.invalidStoredDraft)
        text: qsTr("Clear app list")
        flat: true
        onClicked: {
            panel.errorCode = panel.draft.clear()
            if (panel.errorCode.length === 0) pathInput.text = ""
        }
    }

    // The system dialog follows shortcuts to their programs.
    FileDialog {
        id: programFile
        objectName: "applicationSplitFileDialog"
        title: qsTr("Select a program")
        fileMode: FileDialog.OpenFile
        nameFilters: [qsTr("Programs (*.exe)")]
        onAccepted: {
            if (panel.validDraft) panel.errorCode = panel.draft.addExecutableFile(selectedFile)
        }
    }

    AppDialog {
        id: runningPrograms
        objectName: "applicationSplitRunningDialog"

        property var choices: []
        property string filter: ""
        readonly property var shownChoices: {
            const wanted = filter.trim().toLowerCase()
            if (wanted.length === 0) return choices
            return choices.filter(function(choice) {
                return choice.name.toLowerCase().indexOf(wanted) >= 0 || choice.path.toLowerCase().indexOf(wanted) >= 0
            })
        }

        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(520, parent ? parent.width - 32 : 520)
        height: Math.min(600, parent ? parent.height - 64 : 600)
        title: qsTr("Running programs")
        modal: true
        standardButtons: Dialog.Close

        contentItem: ColumnLayout {
            spacing: Theme.spacingSmall

            TextField {
                id: filterInput
                objectName: "applicationSplitRunningFilter"
                Layout.fillWidth: true
                text: runningPrograms.filter
                placeholderText: qsTr("Search by name or folder")
                Accessible.name: qsTr("Search running programs")
                color: Theme.textPrimary
                placeholderTextColor: Theme.textSecondary
                selectionColor: Theme.primary
                selectedTextColor: Theme.background
                font.pixelSize: Theme.fontLabel
                leftPadding: Theme.spacingMedium
                rightPadding: Theme.spacingMedium
                onTextEdited: runningPrograms.filter = text
                background: Rectangle {
                    implicitHeight: Theme.controlHeight
                    radius: height / 2
                    color: Theme.surfaceElevated
                    border.width: 1
                    border.color: filterInput.activeFocus ? Theme.primary : Theme.outline
                }
            }

            Label {
                objectName: "applicationSplitRunningEmpty"
                Layout.fillWidth: true
                visible: runningPrograms.shownChoices.length === 0
                text: runningPrograms.choices.length === 0
                    ? qsTr("No programs to show. Windows components, Store apps and programs started as administrator are not listed.")
                    : qsTr("No running program matches the search.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }

            ListView {
                id: runningList
                objectName: "applicationSplitRunningList"
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                spacing: Theme.spacingSmall
                model: runningPrograms.shownChoices
                ScrollBar.vertical: ScrollBar { id: runningScroll }

                delegate: RowLayout {
                    id: choiceRow
                    required property var modelData
                    required property int index
                    readonly property bool added: panel.hasEntry(modelData.path)
                    // Keep the Add buttons clear of the scroll bar.
                    width: ListView.view.width - runningScroll.width - Theme.spacingSmall
                    spacing: Theme.spacingSmall

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 0

                        Label {
                            Layout.fillWidth: true
                            text: choiceRow.modelData.name
                            textFormat: Text.PlainText
                            elide: Text.ElideRight
                            color: Theme.textPrimary
                            font.pixelSize: Theme.fontLabel
                            font.bold: true
                        }

                        Label {
                            Layout.fillWidth: true
                            text: choiceRow.modelData.path
                            textFormat: Text.PlainText
                            wrapMode: Text.WrapAnywhere
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontCaption
                        }
                    }

                    AppButton {
                        objectName: "applicationSplitRunningAdd" + choiceRow.index
                        text: choiceRow.added ? qsTr("Added") : qsTr("Add")
                        enabled: !choiceRow.added && panel.validDraft
                        Accessible.name: qsTr("Add %1").arg(choiceRow.modelData.name)
                        onClicked: panel.errorCode = panel.draft.addExecutable(choiceRow.modelData.path)
                    }
                }
            }

            Label {
                objectName: "applicationSplitRunningError"
                Layout.fillWidth: true
                visible: text.length > 0
                text: panel.errorText(panel.errorCode)
                color: Theme.danger
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
        }
    }
}
