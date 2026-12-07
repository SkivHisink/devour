pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

Page {
    id: page

    required property var mods
    signal backRequested()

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

            TextField {
                id: urlField
                objectName: "modRepositoryUrl"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.topMargin: Theme.spacingMedium
                placeholderText: "https://github.com/owner/repo"
                Accessible.name: qsTr("GitHub repository URL")
                maximumLength: 180
                enabled: !page.mods.busy
                selectByMouse: true
                onAccepted: if (install.enabled) page.mods.install(text)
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
                    default: return ""
                    }
                }
            }
            Repeater {
                model: page.mods.installed
                delegate: RowLayout {
                    id: installedMod
                    required property var modelData
                    readonly property bool providesMcp: modelData.providesMcp === true
                    readonly property bool active: providesMcp && page.mods.agentAvailable
                        && page.mods.mcpProvider === modelData.repository
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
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
            }
        }
    }
}
