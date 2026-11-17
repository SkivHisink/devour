import QtQuick
import QtQuick.Controls.Basic
import Devour

// The app's on/off switch: the same rounded track and knob as ToggleRow,
// instead of the Basic style's black-and-white control. The optional text
// (ON/OFF, AUTO/PINNED) sits to the right of the track.
Switch {
    id: control

    spacing: Theme.spacingSmall
    font.pixelSize: Theme.fontCaption
    font.bold: true
    hoverEnabled: true

    // Qt's own accessible actions do not behave like a click on a Switch:
    // Toggle flips `checked` without toggled(), Press emits only clicked().
    // A screen reader therefore changed the switch without applying the
    // setting (or did nothing). Both now act as the user's click.
    function accessibleActivate() {
        if (!control.enabled) return
        control.toggle()
        control.toggled()
        control.clicked()
    }
    Accessible.onToggleAction: accessibleActivate()
    Accessible.onPressAction: accessibleActivate()

    indicator: Rectangle {
        implicitWidth: 48
        implicitHeight: 28
        x: control.leftPadding
        y: (control.height - height) / 2
        radius: height / 2
        opacity: control.enabled ? 1.0 : 0.45
        color: control.checked ? Theme.primaryMuted : "transparent"
        border.width: 2
        border.color: control.checked ? Theme.primary : Theme.outlineStrong

        Rectangle {
            width: 18
            height: 18
            radius: 9
            anchors.verticalCenter: parent.verticalCenter
            x: control.checked ? parent.width - width - 5 : 5
            color: control.checked ? Theme.primary : Theme.textSecondary

            Behavior on x {
                NumberAnimation {
                    duration: Theme.durationFast
                }
            }
        }
    }

    contentItem: Text {
        leftPadding: control.text.length > 0 ? control.indicator.width + control.spacing : control.indicator.width
        text: control.text
        font: control.font
        opacity: control.enabled ? 1.0 : 0.45
        color: control.checked ? Theme.primary : Theme.textSecondary
        verticalAlignment: Text.AlignVCenter
    }
}
