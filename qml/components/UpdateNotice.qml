pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

ColumnLayout {
    id: notice

    required property var controller
    property bool openFailed: false
    readonly property string offeredVersion: controller ? controller.version : ""

    objectName: "updateNotice"
    visible: Qt.platform.os !== "android" && Qt.platform.os !== "ios"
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
        text: qsTr("Open the release page to download and install the update.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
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
        text: qsTr("Could not open the release page. Please try again.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.danger
        font.pixelSize: Theme.fontCaption
    }
}
