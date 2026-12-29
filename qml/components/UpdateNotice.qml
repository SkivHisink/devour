pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

ColumnLayout {
    id: notice

    required property var controller
    // One short row for Home, where every pixel of height belongs to the
    // connection button. About shows the full notice.
    property bool compact: false
    property bool openFailed: false
    readonly property bool canInstallMsi: controller?.canInstallMsi === true
    readonly property string directDownloadName: controller?.directDownloadName ?? ""
    readonly property string installCommand: controller?.installCommand ?? ""
    readonly property string updateStatus: controller?.updateStatus ?? ""
    readonly property string offeredVersion: controller ? controller.version : ""
    readonly property string openError: directDownloadName.length > 0
        ? qsTr("Could not open the update link. Please try again.")
        : qsTr("Could not open the release page. Please try again.")
    readonly property string statusText: {
        switch (updateStatus) {
        case "downloading": return qsTr("Downloading: %1%").arg(controller.updatePercent)
        case "checking": return qsTr("Checking the file...")
        case "confirming": return qsTr("Confirm the installation in the Windows window.")
        case "download_failed": return qsTr("Could not download or verify the update.")
        case "invalid_file": return qsTr("The downloaded file could not be verified.")
        case "cancelled": return qsTr("The update was cancelled.")
        case "launch_failed": return qsTr("Could not start Windows Installer.")
        default: return ""
        }
    }

    function act() {
        openFailed = false
        if (canInstallMsi) controller.startMsiUpdate()
        else openFailed = !(directDownloadName.length > 0 ? controller.openDirectDownload() : controller.openReleasePage())
    }

    objectName: "updateNotice"
    visible: Qt.platform.os !== "ios"
        && controller !== null && controller.available
    spacing: Theme.spacingSmall

    onOfferedVersionChanged: openFailed = false
    onControllerChanged: openFailed = false
    onVisibleChanged: {
        if (!visible) openFailed = false
    }

    RowLayout {
        objectName: "updateNoticeCompactRow"
        Layout.fillWidth: true
        visible: notice.compact
        spacing: Theme.spacingMedium

        ColumnLayout {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            spacing: 2

            Label {
                objectName: "updateNoticeCompactTitle"
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                text: qsTr("Update %1 is available").arg(notice.offeredVersion)
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                color: Theme.textPrimary
                font.pixelSize: Theme.fontLabel
                font.bold: true
            }

            Label {
                objectName: "updateNoticeCompactText"
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                visible: text.length > 0
                text: notice.openFailed ? notice.openError
                    : notice.statusText.length > 0 ? notice.statusText
                    : notice.canInstallMsi ? qsTr("The VPN reconnects after the update.")
                    : notice.installCommand.length > 0 ? qsTr("The install command is in Settings → About.")
                    : ""
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                color: notice.openFailed || (notice.statusText.length > 0 && !notice.controller?.busy)
                    ? Theme.danger : Theme.textSecondary
                font.pixelSize: Theme.fontCaption
            }
        }

        AppButton {
            objectName: "updateNoticeCompactButton"
            enabled: notice.controller !== null && notice.controller.available && !notice.controller.busy
            text: notice.canInstallMsi ? qsTr("Update")
                : notice.directDownloadName.length > 0 ? qsTr("Download") : qsTr("Open release page")
            onClicked: notice.act()
        }
    }

    Label {
        objectName: "updateNoticeTitle"
        visible: !notice.compact
        Layout.fillWidth: true
        Layout.minimumWidth: 0
        text: qsTr("Update %1 is available").arg(notice.offeredVersion)
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textPrimary
        font.pixelSize: Theme.fontLabel
        font.bold: true
    }

    Label {
        objectName: "updateNoticeDescription"
        Layout.fillWidth: true
        Layout.minimumWidth: 0
        visible: !notice.compact && (notice.canInstallMsi || notice.directDownloadName.length === 0)
        text: notice.canInstallMsi ? qsTr("An active VPN disconnects during the update and reconnects automatically afterward.")
            : qsTr("Open the release page to download and install the update.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
    }

    AppButton {
        objectName: "updateNoticePrimaryButton"
        Layout.fillWidth: true
        Layout.minimumWidth: 0
        visible: !notice.compact && (notice.canInstallMsi || notice.directDownloadName.length > 0)
        enabled: notice.controller !== null && notice.controller.available && !notice.controller.busy
        text: notice.canInstallMsi ? qsTr("Update") : qsTr("Download %1").arg(notice.directDownloadName)
        onClicked: notice.act()
    }

    Label {
        objectName: "updateNoticeInstallStatus"
        Layout.fillWidth: true
        Layout.minimumWidth: 0
        visible: !notice.compact && text.length > 0
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: notice.controller?.busy ? Theme.textSecondary : Theme.danger
        font.pixelSize: Theme.fontCaption
        text: notice.statusText
    }

    Label {
        objectName: "updateNoticeInstallCommand"
        Layout.fillWidth: true
        Layout.minimumWidth: 0
        visible: !notice.compact && notice.installCommand.length > 0
        text: notice.installCommand
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textPrimary
        font.pixelSize: Theme.fontCaption
    }

    AppButton {
        objectName: "updateNoticeCopyButton"
        Layout.fillWidth: true
        Layout.minimumWidth: 0
        visible: !notice.compact && notice.installCommand.length > 0
        text: qsTr("Copy install command")
        onClicked: {
            clipboardHelper.selectAll()
            clipboardHelper.copy()
        }
    }

    TextEdit {
        id: clipboardHelper
        visible: false
        text: notice.installCommand
    }

    AppButton {
        objectName: "updateNoticeOpenButton"
        visible: !notice.compact
        Layout.fillWidth: true
        Layout.minimumWidth: 0
        text: qsTr("Open release page")
        enabled: notice.controller !== null && notice.controller.available
            && !notice.controller.busy
        onClicked: notice.openFailed = !notice.controller.openReleasePage()
    }

    Label {
        objectName: "updateNoticeError"
        Layout.fillWidth: true
        Layout.minimumWidth: 0
        visible: !notice.compact && notice.openFailed
        text: notice.openError
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.danger
        font.pixelSize: Theme.fontCaption
    }
}
