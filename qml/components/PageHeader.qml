import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Header of a full page: a back arrow on pushed pages, then a large title
// and an optional one-line explanation underneath.
Item {
    id: header

    property string title: ""
    property string subtitle: ""
    property bool backVisible: true
    property bool backEnabled: true
    // Optional icon button at the right of the title, e.g. the settings of
    // what the page lists.
    property string actionIcon: ""
    property string actionName: ""

    signal backClicked()
    signal actionClicked()

    implicitHeight: column.implicitHeight + Theme.spacingMedium

    // Keep scrolled page content from painting through the fixed header.
    Rectangle { visible: Theme.mobilePlatform; anchors.fill: parent; color: Theme.background }

    ColumnLayout {
        id: column

        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.leftMargin: Theme.spacingLarge
        anchors.rightMargin: Theme.spacingLarge
        anchors.topMargin: Theme.spacingSmall
        spacing: Theme.spacingTiny

        AbstractButton {
            id: backButton

            objectName: "pageBackButton"

            // Pulled left so the arrow lines up with the title text.
            Layout.leftMargin: -Theme.spacingSmall
            visible: header.backVisible
            enabled: header.backEnabled
            implicitWidth: Theme.controlHeight
            implicitHeight: Theme.controlHeight
            hoverEnabled: true
            Accessible.role: Accessible.Button
            Accessible.name: qsTr("Back")
            onClicked: header.backClicked()

            background: Rectangle {
                radius: height / 2
                color: backButton.down
                    ? Theme.surfaceInteractive
                    : backButton.hovered
                      ? Theme.surfaceElevated
                      : "transparent"
            }

            contentItem: Item {
                AppIcon {
                    anchors.centerIn: parent
                    width: 22
                    height: 22
                    name: "back"
                    color: backButton.enabled
                        ? Theme.textPrimary
                        : Theme.textSecondary
                }
            }
        }

        Item {
            Layout.fillWidth: true
            visible: !header.backVisible
            implicitHeight: Theme.spacingSmall
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.spacingSmall

            Label {
                Layout.fillWidth: true
                visible: header.title.length > 0
                text: header.title
                textFormat: Text.PlainText
                color: Theme.textPrimary
                font.pixelSize: Theme.fontDisplay
                font.bold: true
                wrapMode: Text.WordWrap
                Accessible.role: Accessible.Heading
            }

            AbstractButton {
                id: actionButton

                objectName: "pageActionButton"

                visible: header.actionIcon.length > 0
                implicitWidth: Theme.controlHeight
                implicitHeight: Theme.controlHeight
                hoverEnabled: true
                Accessible.role: Accessible.Button
                Accessible.name: header.actionName
                ToolTip.visible: Theme.hoverTooltipsEnabled && hovered && header.actionName.length > 0
                ToolTip.delay: 600
                ToolTip.text: header.actionName
                onClicked: header.actionClicked()

                background: Rectangle {
                    radius: height / 2
                    color: actionButton.down
                        ? Theme.surfaceInteractive
                        : actionButton.hovered
                          ? Theme.surfaceElevated
                          : "transparent"
                }

                contentItem: Item {
                    AppIcon {
                        anchors.centerIn: parent
                        width: 24
                        height: 24
                        name: header.actionIcon
                        color: Theme.textPrimary
                    }
                }
            }
        }

        Label {
            Layout.fillWidth: true
            visible: header.subtitle.length > 0
            text: header.subtitle
            color: Theme.textSecondary
            font.pixelSize: Theme.fontCaption
            wrapMode: Text.WordWrap
        }
    }
}
