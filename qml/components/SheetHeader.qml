import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Top of a bottom sheet: grab handle, title and a Close button.
Item {
    id: header

    property string title: ""
    property string closeObjectName: ""
    property bool closeEnabled: true

    signal closeClicked()

    implicitHeight: column.implicitHeight + Theme.spacingSmall
    Layout.minimumHeight: Theme.mobilePlatform ? implicitHeight : -1

    Rectangle { visible: Theme.mobilePlatform; anchors.fill: parent; color: Theme.surface }

    ColumnLayout {
        id: column

        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.leftMargin: Theme.spacingLarge
        anchors.rightMargin: Theme.spacingMedium
        anchors.topMargin: Theme.spacingSmall
        spacing: Theme.spacingSmall

        Rectangle {
            Layout.alignment: Qt.AlignHCenter
            implicitWidth: 40
            implicitHeight: 4
            radius: 2
            color: Theme.outlineStrong
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.spacingSmall

            Label {
                Layout.fillWidth: true
                text: header.title
                color: Theme.textPrimary
                font.pixelSize: Theme.fontTitle
                font.bold: true
                wrapMode: Text.WordWrap
                Accessible.role: Accessible.Heading
            }

            // A regular (not flat) button, filled like every other dialog
            // button; a flat one showed no background or outline at all.
            AppButton {
                objectName: header.closeObjectName
                text: qsTr("Close")
                enabled: header.closeEnabled
                Accessible.name: qsTr("Close %1").arg(header.title)
                onClicked: header.closeClicked()
            }
        }
    }
}
