import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Version and build facts, the update check, and the state of the local diagnostic log.
Page {
    id: page

    required property var applicationController

    readonly property string diagnosticsText: {
        switch (page.applicationController.diagnosticsState) {
        case "not_enabled":
            return qsTr("Not recorded in this build")
        case "active":
            return qsTr("Diagnostic log is being recorded")
        case "incomplete":
            return qsTr("Diagnostic log is incomplete: some events were dropped")
        case "disabled":
            return qsTr("Diagnostic log is turned off (Settings > Application)")
        default:
            return qsTr("Diagnostic log is unavailable: check local storage")
        }
    }

    signal backRequested()
    signal privacyRequested()

    background: Rectangle {
        color: Theme.background
    }

    header: PageHeader {
        title: qsTr("About")
        onBackClicked: page.backRequested()
    }

    component InfoRow: ColumnLayout {
        id: infoRow

        property string label: ""
        property string value: ""

        Layout.fillWidth: true
        spacing: 2

        Label {
            Layout.fillWidth: true
            text: infoRow.label
            color: Theme.textSecondary
            font.pixelSize: Theme.fontCaption
            font.bold: true
            font.letterSpacing: Theme.letterSpacingWide
        }

        Label {
            Layout.fillWidth: true
            text: infoRow.value
            color: Theme.textPrimary
            font.pixelSize: Theme.fontBody
            wrapMode: Text.WordWrap
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.topMargin: Theme.spacingSmall
            implicitHeight: 1
            color: Theme.outline
        }
    }

    ScrollView {
        id: scroll

        anchors.fill: parent
        clip: true
        contentWidth: availableWidth
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

        ColumnLayout {
            width: Math.max(0, scroll.availableWidth - Theme.spacingLarge * 2)
            x: Theme.spacingLarge
            spacing: Theme.spacingMedium

            ColumnLayout {
                Layout.fillWidth: true
                Layout.bottomMargin: Theme.spacingSmall
                spacing: 2

                Label {
                    text: qsTr("Devour")
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontTitle
                    font.bold: true
                }

                Label {
                    text: qsTr("Private by default")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                }
            }

            InfoRow {
                objectName: "aboutVersion"
                label: qsTr("VERSION")
                value: Qt.application.version.length > 0
                    ? Qt.application.version
                    : qsTr("Unknown")
            }

            NavigationRow {
                objectName: "checkForUpdatesRow"

                property var updates: page.applicationController.updateDiscoveryController ?? null

                Layout.fillWidth: true
                leftPadding: 0
                rightPadding: 0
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
                    return ""
                }
                enabled: updates?.canCheck === true
                showChevron: false
                onClicked: updates.checkNow()
            }

            UpdateNotice {
                Layout.fillWidth: true
                Layout.bottomMargin: Theme.spacingSmall
                controller: page.applicationController.updateDiscoveryController ?? null
            }

            InfoRow {
                label: qsTr("BUILD")
                value: page.applicationController.demoMode
                    ? qsTr("Demo build - no real tunnel is started")
                    : qsTr("Production build")
            }

            InfoRow {
                objectName: "aboutDiagnostics"
                label: qsTr("DIAGNOSTICS")
                value: page.diagnosticsText
            }

            NavigationRow {
                objectName: "privacyPolicyRow"
                Layout.fillWidth: true
                leftPadding: 0
                rightPadding: 0
                text: qsTr("Privacy policy")
                value: qsTr("What data the app handles and who receives it")
                onClicked: page.privacyRequested()
            }

            AppButton {
                id: reportButton
                objectName: "aboutReportProblemButton"
                Layout.fillWidth: true
                Layout.topMargin: Theme.spacingSmall
                Layout.bottomMargin: Theme.spacingLarge
                text: qsTr("Report a problem")
                Accessible.name: text
                onClicked: page.applicationController.requestMetadataReport("status")

                background: Rectangle {
                    implicitHeight: Theme.controlHeight
                    radius: height / 2
                    color: reportButton.down ? Theme.surfaceInteractive
                        : reportButton.hovered ? Theme.surfaceElevated : Theme.surface
                    border.width: 1
                    border.color: reportButton.hovered ? Theme.outlineStrong : Theme.outline
                }

                contentItem: Text {
                    text: reportButton.text
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontLabel
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                    leftPadding: Theme.spacingMedium
                    rightPadding: Theme.spacingMedium
                }
            }
        }
    }
}
