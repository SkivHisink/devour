import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// One on/off setting of a settings list: title, one-line explanation, a switch
// at the right and a hairline underneath. Pressing anywhere on the row flips
// the switch.
AbstractButton {
    id: row

    property string description: ""
    property bool separatorVisible: true

    signal toggledByUser(bool checked)

    checkable: true
    implicitWidth: 320
    implicitHeight: Math.max(64, rowLayout.implicitHeight + Theme.spacingMedium * 2)
    leftPadding: Theme.spacingLarge
    rightPadding: Theme.spacingLarge
    hoverEnabled: true
    Accessible.role: Accessible.CheckBox
    Accessible.checkable: true
    Accessible.checked: checked
    Accessible.name: text
    Accessible.description: description
    onToggled: row.toggledByUser(checked)

    background: Rectangle {
        color: row.down
            ? Theme.surfaceInteractive
            : row.hovered && row.enabled
              ? Theme.surface
              : "transparent"

        Rectangle {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.leftMargin: row.leftPadding
            anchors.rightMargin: row.rightPadding
            height: 1
            visible: row.separatorVisible
            color: Theme.outline
        }
    }

    contentItem: RowLayout {
        id: rowLayout

        spacing: Theme.spacingMedium
        opacity: row.enabled ? 1.0 : 0.45

        ColumnLayout {
            Layout.fillWidth: true
            spacing: 2

            Label {
                Layout.fillWidth: true
                text: row.text
                color: Theme.textPrimary
                font.pixelSize: Theme.fontSubtitle
                wrapMode: Text.WordWrap
            }

            Label {
                Layout.fillWidth: true
                visible: row.description.length > 0
                text: row.description
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
        }

        // Drawn rather than a Switch control: the row itself is the control,
        // so a nested Switch would take its own clicks.
        Rectangle {
            implicitWidth: 48
            implicitHeight: 28
            radius: height / 2
            color: row.checked ? Theme.primaryMuted : "transparent"
            border.width: 2
            border.color: row.checked ? Theme.primary : Theme.outlineStrong

            Rectangle {
                width: 18
                height: 18
                radius: 9
                anchors.verticalCenter: parent.verticalCenter
                x: row.checked ? parent.width - width - 5 : 5
                color: row.checked ? Theme.primary : Theme.textSecondary

                Behavior on x {
                    NumberAnimation {
                        duration: Theme.durationFast
                    }
                }
            }
        }
    }
}
