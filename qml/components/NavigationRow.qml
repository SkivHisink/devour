import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// One row of a navigation list: icon, title, current value, chevron, and a
// hairline separator underneath. Pressing it opens the page it names.
AbstractButton {
    id: row

    property string iconName: ""
    property url flagSource: ""
    property string value: ""
    property string trailingText: ""
    property bool danger: false
    property bool showChevron: true
    property bool separatorVisible: true

    implicitWidth: 320
    implicitHeight: Math.max(60, rowLayout.implicitHeight + Theme.spacingSmall * 2)
    leftPadding: Theme.spacingLarge
    rightPadding: Theme.spacingLarge
    hoverEnabled: true
    Accessible.role: Accessible.Button
    Accessible.name: [text, value, trailingText].filter(Boolean).join(", ")

    background: Rectangle {
        color: row.down
            ? Theme.surfaceInteractive
            : row.hovered && row.enabled
              ? Theme.surface
              : "transparent"
        border.width: row.visualFocus ? 2 : 0
        border.color: Theme.primary

        Rectangle {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.leftMargin: row.leftPadding
                + (leading.visible ? leading.implicitWidth + Theme.spacingMedium : 0)
            anchors.rightMargin: row.rightPadding
            height: 1
            visible: row.separatorVisible
            color: Theme.outline
        }
    }

    contentItem: RowLayout {
        id: rowLayout

        spacing: Theme.spacingMedium
        opacity: row.enabled ? 1.0 : 0.5

        Item {
            id: leading
            visible: row.iconName.length > 0 || flag.status === Image.Ready
            implicitWidth: flag.status === Image.Ready ? 38 : 36
            implicitHeight: 36

            Rectangle {
                objectName: "navigationRowIconBackground"
                anchors.centerIn: parent
                width: 36
                height: 36
                visible: row.iconName.length > 0 && flag.status !== Image.Ready
                radius: Theme.radiusSmall
                color: row.danger
                    ? Qt.alpha(Theme.danger, 0.14)
                    : Theme.surfaceElevated

                AppIcon {
                    anchors.centerIn: parent
                    width: 20
                    height: 20
                    name: row.iconName
                    color: row.danger ? Theme.danger : Theme.primary
                }
            }

            Image {
                id: flag
                objectName: "navigationRowFlag"
                anchors.centerIn: parent
                width: 38
                height: 24
                source: row.flagSource
                fillMode: Image.Stretch
                visible: status === Image.Ready
            }
        }

        ColumnLayout {
            Layout.fillWidth: true
            spacing: 2

            Label {
                Layout.fillWidth: true
                text: row.text
                textFormat: Text.PlainText
                color: row.danger ? Theme.danger : Theme.textPrimary
                font.pixelSize: Theme.fontSubtitle
                wrapMode: Text.WordWrap
            }

            Label {
                Layout.fillWidth: true
                visible: row.value.length > 0
                text: row.value
                textFormat: Text.PlainText
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
        }

        Label {
            visible: row.trailingText.length > 0
            text: row.trailingText
            textFormat: Text.PlainText
            color: Theme.textSecondary
            font.pixelSize: Theme.fontCaption
        }

        AppIcon {
            visible: row.showChevron
            implicitWidth: 18
            implicitHeight: 18
            name: "chevron"
            color: Theme.textSecondary
        }
    }
}
