import QtQuick
import QtQuick.Controls.Basic
import Devour

// Small pill used for build-mode and connection-state labels.
Rectangle {
    id: badge

    property string text: ""
    property color accentColor: Theme.textSecondary
    property bool showsDot: true

    implicitWidth: row.implicitWidth + Theme.spacingMedium
    implicitHeight: Math.round(Theme.controlHeight * 0.62)
    radius: height / 2
    color: Qt.alpha(accentColor, 0.12)
    border.width: 1
    border.color: Qt.alpha(accentColor, 0.42)

    Behavior on color {
        ColorAnimation {
            duration: Theme.durationMedium
        }
    }

    Row {
        id: row

        anchors.centerIn: parent
        spacing: Theme.spacingSmall

        Rectangle {
            anchors.verticalCenter: parent.verticalCenter
            visible: badge.showsDot
            width: 7
            height: 7
            radius: width / 2
            color: badge.accentColor
        }

        Label {
            anchors.verticalCenter: parent.verticalCenter
            text: badge.text
            color: badge.accentColor
            font.pixelSize: Theme.fontCaption
            font.bold: true
            font.letterSpacing: Theme.letterSpacingWide
        }
    }
}
