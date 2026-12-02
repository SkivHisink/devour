import QtQuick
import QtQuick.Controls.Basic
import Devour

// The app's context menu: a rounded card with an outline, instead of the
// Basic style's square black box with a white frame.
Menu {
    id: control

    padding: Theme.spacingTiny
    margins: Theme.spacingSmall
    font.pixelSize: Theme.fontLabel
    delegate: AppMenuItem {}

    background: Rectangle {
        implicitWidth: 260
        radius: Theme.radiusMedium
        color: Theme.surface
        border.width: 1
        border.color: Theme.outlineStrong
    }

    enter: Transition {
        NumberAnimation { property: "opacity"; from: 0; to: 1; duration: Theme.durationFast }
    }
    exit: Transition {
        NumberAnimation { property: "opacity"; from: 1; to: 0; duration: Theme.durationFast }
    }
}
