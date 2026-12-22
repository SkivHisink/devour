pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

ColumnLayout {
    id: notice

    required property var controller
    property bool openFailed: false
    readonly property bool canInstallMsi: controller?.canInstallMsi === true
    readonly property string directDownloadName: controller?.directDownloadName ?? ""
    readonly property string installCommand: controller?.installCommand ?? ""
    readonly property string updateStatus: controller?.updateStatus ?? ""
    readonly property string offeredVersion: controller ? controller.version : ""

    objectName: "updateNotice"
    visible: Qt.platform.os !== "ios"
        && controller !== null && controller.available
    spacing: Theme.spacingSmall

    onOfferedVersionChanged: openFailed = false
    onControllerChanged: openFailed = false
    onVisibleChanged: {
        if (!visible) openFailed = false
    }

    Label {
        objectName: "updateNoticeTitle"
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
        visible: notice.canInstallMsi || notice.directDownloadName.length === 0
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
        visible: notice.canInstallMsi || notice.directDownloadName.length > 0
        enabled: notice.controller !== null && notice.controller.available && !notice.controller.busy
        text: notice.canInstallMsi ? qsTr("Update") : qsTr("Download %1").arg(notice.directDownloadName)
        onClicked: {
            notice.openFailed = false
            if (notice.canInstallMsi) notice.controller.startMsiUpdate()
            else notice.openFailed = !notice.controller.openDirectDownload()
        }
    }

    Label {
        objectName: "updateNoticeInstallStatus"
        Layout.fillWidth: true
        Layout.minimumWidth: 0
        visible: text.length > 0
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: notice.controller?.busy ? Theme.textSecondary : Theme.danger
        font.pixelSize: Theme.fontCaption
        text: {
            switch (notice.updateStatus) {
            case "downloading": return qsTr("Downloading: %1%").arg(notice.controller.updatePercent)
            case "checking": return qsTr("Checking the file...")
            case "confirming": return qsTr("Confirm the installation in the Windows window.")
            case "download_failed": return qsTr("Could not download or verify the update.")
            case "invalid_file": return qsTr("The downloaded file could not be verified.")
            case "cancelled": return qsTr("The update was cancelled.")
            case "launch_failed": return qsTr("Could not start Windows Installer.")
            default: return ""
            }
        }
    }

    Label {
        objectName: "updateNoticeInstallCommand"
        Layout.fillWidth: true
        Layout.minimumWidth: 0
        visible: notice.installCommand.length > 0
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
        visible: notice.installCommand.length > 0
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
        visible: notice.openFailed
        text: notice.directDownloadName.length > 0
            ? qsTr("Could not open the update link. Please try again.")
            : qsTr("Could not open the release page. Please try again.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.danger
        font.pixelSize: Theme.fontCaption
    }
}
