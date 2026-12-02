import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// One entry of AppMenu: rounded highlight on hover/keyboard focus and an
// optional colour mark (for example the path a rule sends traffic to).
MenuItem {
    id: control

    property color markColor: "transparent"

    implicitHeight: Theme.controlHeight
    leftPadding: Theme.spacingMedium
    rightPadding: Theme.spacingMedium
    topPadding: Theme.spacingTiny
    bottomPadding: Theme.spacingTiny
    font.pixelSize: Theme.fontLabel
    hoverEnabled: true
    indicator: null
    arrow: null

    contentItem: RowLayout {
        spacing: Theme.spacingSmall
        opacity: control.enabled ? 1.0 : 0.5
        Rectangle {
            visible: control.markColor.a > 0
            Layout.preferredWidth: 8
            Layout.preferredHeight: 8
            radius: 4
            color: control.markColor
        }
        Text {
            Layout.fillWidth: true
            text: control.text
            font: control.font
            color: Theme.textPrimary
            elide: Text.ElideRight
            verticalAlignment: Text.AlignVCenter
        }
    }

    background: Rectangle {
        implicitWidth: 200
        radius: Theme.radiusSmall
        color: control.down ? Theme.surfaceInteractive
            : control.highlighted ? Theme.surfaceElevated : "transparent"
    }
}
