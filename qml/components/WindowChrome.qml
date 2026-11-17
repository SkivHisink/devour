pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// The window's own title bar, drawn in the application's colours.
//
// The system frame is light and square-cornered while everything below it is
// dark; on the same screen the two read as two different programs. Drawing the
// bar here is the only way to make it match, since Windows offers no way to
// theme the real one beyond a colour.
//
// What that costs, and what is therefore reimplemented below: dragging the
// window and the keyboard/screen-reader affordances the system buttons would
// have had. The window has one fixed size, so there is no resizing and no
// double-click maximise. Nothing here changes what the buttons do -- minimise still
// minimises and close still asks the window to close, which App.qml turns into
// hiding to the notification area -- because a title bar that behaves
// unusually is worse than one that looks out of place.
Item {
    id: chrome

    required property Window window

    implicitHeight: 44

    Rectangle {
        anchors.fill: parent
        color: Theme.surface

        // A hairline instead of a hard edge: the bar should read as part of
        // the same surface, not as a separate strip pasted on top.
        Rectangle {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            height: 1
            color: Theme.outline
        }
    }

    // The whole bar is the drag handle, minus the buttons, which sit above it
    // in the stacking order and take their own presses.
    MouseArea {
        anchors.fill: parent
        acceptedButtons: Qt.LeftButton
        onPressed: chrome.window.startSystemMove()
    }

    RowLayout {
        anchors.fill: parent
        anchors.leftMargin: Theme.spacingMedium
        spacing: 0

        Label {
            text: chrome.window.title
            color: Theme.textSecondary
            font.pixelSize: Theme.fontCaption
            font.letterSpacing: Theme.letterSpacingWide
            Layout.alignment: Qt.AlignVCenter
        }

        Item {
            Layout.fillWidth: true
        }

        ChromeButton {
            action: "minimise"
            accessibleName: qsTr("Minimise")
            onTriggered: chrome.window.showMinimized()
        }

        ChromeButton {
            action: "close"
            accessibleName: qsTr("Close")
            danger: true
            onTriggered: chrome.window.close()
        }
    }

    // Drawn rather than typed: the glyphs the system bar uses come from a font
    // that is not guaranteed to be present, and a missing glyph in a close
    // button is not a failure anyone can recover from.
    component ChromeButton: Item {
        id: button

        required property string action
        required property string accessibleName
        property bool danger: false

        signal triggered()

        implicitWidth: 46
        implicitHeight: chrome.implicitHeight

        Accessible.role: Accessible.Button
        Accessible.name: button.accessibleName
        Accessible.onPressAction: button.triggered()

        Rectangle {
            anchors.fill: parent
            color: button.danger ? Theme.danger : Theme.surfaceInteractive
            opacity: tap.pressed ? 0.85 : (hoverHandler.hovered ? 0.55 : 0.0)
            Behavior on opacity {
                NumberAnimation { duration: 90 }
            }
        }

        // Minimise: a single rule near the baseline.
        Rectangle {
            visible: button.action === "minimise"
            anchors.centerIn: parent
            anchors.verticalCenterOffset: 4
            width: 11
            height: 1
            color: hoverHandler.hovered ? Theme.textPrimary : Theme.textSecondary
        }

        // Close: two strokes crossed, so no font is involved.
        Item {
            visible: button.action === "close"
            anchors.centerIn: parent
            width: 11
            height: 11

            Rectangle {
                anchors.centerIn: parent
                width: parent.width * Math.SQRT2
                height: 1
                rotation: 45
                color: hoverHandler.hovered ? Theme.textPrimary : Theme.textSecondary
            }

            Rectangle {
                anchors.centerIn: parent
                width: parent.width * Math.SQRT2
                height: 1
                rotation: -45
                color: hoverHandler.hovered ? Theme.textPrimary : Theme.textSecondary
            }
        }

        HoverHandler {
            id: hoverHandler
        }

        TapHandler {
            id: tap

            onTapped: button.triggered()
        }
    }
}
