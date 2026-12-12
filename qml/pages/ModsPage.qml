pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

Page {
    id: page

    required property var mods
    signal backRequested()
    signal panelRequested(string repository, string modName)

    readonly property bool hasInstalledMods: mods.installed.length > 0
    onHasInstalledModsChanged: if (!hasInstalledMods) search.clear()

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
                    case "asset": return qsTr("The mod application could not be downloaded.")
                    case "integrity": return qsTr("The mod application failed its integrity check.")
                    case "launch": return qsTr("The mod application could not be opened.")
                    case "launch_privileged": return qsTr("Open this mod from a standard user session.")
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
                visible: page.hasInstalledMods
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
                text: page.hasInstalledMods ? qsTr("No matching mods") : qsTr("No mods installed")
            }
            Repeater {
                model: page.installedRows
                delegate: ColumnLayout {
                    id: installedMod
                    required property var modelData
                    readonly property bool providesMcp: modelData.providesMcp === true
                    readonly property bool external: modelData.external === true
                    readonly property bool canOpenPanel: modelData.canOpenPanel === true
                    readonly property bool requiresPanelUpdate: modelData.requiresPanelUpdate === true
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
                            text: qsTr("Remove")
                            flat: true
                            enabled: !page.mods.busy
                            onClicked: page.mods.remove(installedMod.modelData.repository)
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: installedMod.requiresPanelUpdate
                        objectName: "modPanelUpdateNotice"
                        text: qsTr("Update this mod to open it in Devour.")
                        textFormat: Text.PlainText
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    AppButton {
                        objectName: !installedMod.external ? ""
                            : installedMod.canOpenPanel ? "openModPanelButton"
                            : installedMod.requiresPanelUpdate ? "updateLegacyModButton" : "openModRepositoryButton"
                        Layout.alignment: Qt.AlignRight
                        visible: installedMod.external
                        enabled: !page.mods.busy
                        text: installedMod.canOpenPanel ? qsTr("Open mod")
                            : installedMod.requiresPanelUpdate ? qsTr("Update mod") : qsTr("Open repository")
                        onClicked: {
                            const repository = installedMod.modelData.repository
                            if (installedMod.canOpenPanel) {
                                if (page.mods.openPanel(repository))
                                    page.panelRequested(repository, installedMod.modelData.name)
                            } else {
                                const url = "https://github.com/" + repository
                                if (installedMod.requiresPanelUpdate) {
                                    urlField.text = url
                                    page.mods.install(url)
                                } else {
                                    Qt.openUrlExternally(url)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
