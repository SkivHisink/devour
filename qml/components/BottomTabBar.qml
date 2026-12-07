pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// The always-visible bar under the content. Pressing the current tab again is reported too, so
// the shell can return that tab to its first page.
Rectangle {
    id: bar

    property int currentIndex: 0

    signal tabClicked(int index)

    implicitHeight: 60
    color: Theme.surface

    // The same hairline the title bar uses, mirrored to the top edge.
    Rectangle {
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        height: 1
        color: Theme.outline
    }

    RowLayout {
        anchors.centerIn: parent
        anchors.verticalCenterOffset: 1
        spacing: Theme.spacingLarge

        Repeater {
            model: [
                { "icon": "home", "label": qsTr("Home"), "name": "homeTab" },
                { "icon": "servers", "label": qsTr("Servers"), "name": "serversTab" },
                { "icon": "settings", "label": qsTr("Settings"), "name": "settingsTab" },
                { "icon": "plus", "label": qsTr("Keys"), "name": "keysTab" }
            ]

            delegate: AbstractButton {
                id: tab

                required property var modelData
                required property int index

                readonly property bool current: bar.currentIndex === index

                objectName: modelData.name
                implicitWidth: 56
                implicitHeight: 44
                hoverEnabled: true
                // The label is for screen readers and the tooltip; the bar
                // itself shows only the icon.
                text: modelData.label
                Accessible.role: Accessible.PageTab
                Accessible.name: text
                Accessible.selected: current
                // Qt exposes no Press action for the PageTab role on its own,
                // so screen readers (AT-SPI, UIA) could only focus a tab.
                Accessible.onPressAction: bar.tabClicked(index)
                ToolTip.visible: Theme.hoverTooltipsEnabled && hovered
                ToolTip.delay: 600
                ToolTip.text: text
                onClicked: bar.tabClicked(index)

                background: Rectangle {
                    radius: Theme.radiusSmall
                    color: tab.down
                        ? Theme.surfaceInteractive
                        : tab.hovered
                          ? Theme.surfaceElevated
                          : "transparent"
                }

                contentItem: Item {
                    AppIcon {
                        anchors.centerIn: parent
                        width: 26
                        height: 26
                        name: tab.modelData.icon
                        strokeWidth: tab.current ? 2.0 : 1.7
                        color: tab.current
                            ? Theme.primary
                            : Theme.textSecondary
                    }
                }
            }
        }
    }
}
