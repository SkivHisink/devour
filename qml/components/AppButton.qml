import QtQuick
import QtQuick.Controls.Basic
import Devour

// The one push button of the app: a rounded pill instead of the square
// Basic-style rectangle. `highlighted` marks the primary action, `flat` a
// quiet text action, `danger` a destructive one. A label that still does not
// fit is elided and shown in full as a tooltip.
Button {
    id: control

    property bool danger: false

    implicitHeight: Theme.mobilePlatform ? Math.max(Theme.controlHeight,
        (contentItem ? contentItem.implicitHeight : 0) + topPadding + bottomPadding) : Theme.controlHeight
    leftPadding: Theme.spacingMedium
    rightPadding: Theme.spacingMedium
    topPadding: Theme.mobilePlatform ? Theme.spacingSmall : 0
    bottomPadding: Theme.mobilePlatform ? Theme.spacingSmall : 0
    font.pixelSize: Theme.fontLabel
    hoverEnabled: true
    Accessible.name: text

    ToolTip.visible: Theme.hoverTooltipsEnabled && control.hovered && buttonLabel.truncated
    ToolTip.text: control.text
    ToolTip.delay: 400

    background: Rectangle {
        implicitWidth: 88
        implicitHeight: Theme.controlHeight
        radius: height / 2
        opacity: control.enabled ? 1.0 : 0.55
        color: {
            if (control.highlighted) {
                return control.down ? Theme.primaryPressed : Theme.primaryStrong
            }
            if (control.flat) {
                return control.down || control.hovered ? Theme.surfaceElevated : "transparent"
            }
            return control.down ? Theme.surfaceInteractive
                : control.hovered ? Theme.surfaceInteractive : Theme.surfaceElevated
        }
        border.width: control.visualFocus ? 2 : control.highlighted || control.flat ? 0 : 1
        border.color: control.visualFocus ? Theme.textPrimary
            : control.danger ? Qt.alpha(Theme.danger, 0.6)
            : control.hovered ? Theme.outlineStrong : Theme.outline

        Behavior on color {
            ColorAnimation {
                duration: Theme.durationFast
            }
        }
    }

    contentItem: Text {
        id: buttonLabel

        text: control.text
        textFormat: Text.PlainText
        font: control.font
        opacity: control.enabled ? 1.0 : 0.6
        color: control.highlighted ? Theme.background
            : control.danger ? Theme.danger
            : control.flat && control.hovered ? Theme.primary
            : Theme.textPrimary
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        elide: Theme.mobilePlatform ? Text.ElideNone : Text.ElideRight
        wrapMode: Theme.mobilePlatform ? Text.Wrap : Text.NoWrap
    }
}
