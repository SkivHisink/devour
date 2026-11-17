import QtQuick
import QtQuick.Controls.Basic
import Devour

// The app's single-choice circle, instead of the Basic style's black disc:
// an outlined ring at rest, filled with the primary colour when chosen.
// Pointing anywhere on the row, the label included, brightens the ring and
// tints the row, so the whole line reads as one click target.
RadioButton {
    id: control

    spacing: Theme.spacingSmall
    padding: Theme.spacingSmall
    hoverEnabled: true
    font.pixelSize: Theme.fontLabel
    implicitHeight: Math.max(Theme.controlHeight,
        implicitContentHeight + topPadding + bottomPadding,
        implicitIndicatorHeight + topPadding + bottomPadding)

    FontMetrics { id: lineMetrics; font: control.font }

    background: Rectangle {
        radius: Theme.radiusSmall
        color: control.enabled && (control.hovered || control.down) ? Theme.surfaceElevated : "transparent"
        Behavior on color { ColorAnimation { duration: Theme.durationFast } }
    }

    indicator: Rectangle {
        objectName: "radioRing"
        implicitWidth: 22
        implicitHeight: 22
        x: control.leftPadding
        // Centred on the first line, so a wrapped label keeps the ring beside its start.
        y: control.topPadding + Math.max(0, Math.round((lineMetrics.height - height) / 2))
        radius: width / 2
        opacity: control.enabled ? 1.0 : 0.45
        color: control.checked ? Theme.primaryMuted : control.hovered ? Theme.surfaceInteractive : Theme.surface
        border.width: 2
        border.color: control.down ? Theme.primaryPressed
            : control.checked ? Theme.primary
            : control.hovered ? Theme.textSecondary : Theme.outlineStrong
        Behavior on color { ColorAnimation { duration: Theme.durationFast } }
        Behavior on border.color { ColorAnimation { duration: Theme.durationFast } }

        Rectangle {
            objectName: "radioDot"
            anchors.centerIn: parent
            width: 10
            height: 10
            radius: 5
            color: Theme.primary
            visible: control.checked
        }
    }

    contentItem: Label {
        leftPadding: control.indicator.width + control.spacing
        topPadding: Math.max(0, Math.round((control.indicator.height - lineMetrics.height) / 2))
        text: control.text
        font: control.font
        color: Theme.textPrimary
        opacity: control.enabled ? 1.0 : 0.45
        wrapMode: Text.WordWrap
    }
}
