import QtQuick
import QtQuick.Controls.Basic
import Devour

// The app's drop-down list: a rounded field with a chevron and a rounded
// popup, instead of the Basic style's square grey box.
ComboBox {
    id: control

    implicitHeight: Theme.mobilePlatform ? Math.max(Theme.controlHeight,
        contentItem.implicitHeight + Theme.spacingSmall * 2) : Theme.controlHeight
    font.pixelSize: Theme.fontLabel
    hoverEnabled: true
    // Specialized callers retain their own guarded protocol delegates.
    property bool useMobileDelegate: true

    // Qt gives the ComboBox and ItemDelegate roles no accessible Press, so a
    // screen reader could neither open the list nor pick an entry. Press
    // opens/closes the list; an entry's Press is its normal click, which
    // the ComboBox already turns into the selection.
    Accessible.onPressAction: {
        if (!control.enabled) return
        if (control.popup.visible) control.popup.close()
        else control.popup.open()
    }

    property Component mobileDelegate: ItemDelegate {
        id: option
        Accessible.onPressAction: if (option.enabled) option.clicked()
        width: control.width - 8
        implicitHeight: Math.max(Theme.controlHeight,
            contentItem.paintedHeight + topPadding + bottomPadding)
        height: implicitHeight
        padding: Theme.spacingSmall
        text: control.textRole.length > 0
            ? (model[control.textRole] ?? control.textAt(index)) : modelData
        highlighted: control.highlightedIndex === index
        contentItem: Text {
            text: option.text
            textFormat: Text.PlainText
            width: option.availableWidth
            font: control.font
            color: Theme.textPrimary
            wrapMode: Text.Wrap
            verticalAlignment: Text.AlignVCenter
        }
        background: Rectangle {
            radius: Theme.radiusSmall
            color: parent.highlighted ? Theme.surfaceInteractive : "transparent"
        }
    }

    Binding { target: control; property: "delegate"; value: control.mobileDelegate; when: Theme.mobilePlatform && control.useMobileDelegate }

    background: Rectangle {
        implicitWidth: 160
        implicitHeight: Theme.controlHeight
        radius: height / 2
        opacity: control.enabled ? 1.0 : 0.55
        color: control.pressed || control.hovered ? Theme.surfaceInteractive : Theme.surfaceElevated
        border.width: 1
        border.color: control.activeFocus || control.popup.visible ? Theme.primary : Theme.outline
    }

    contentItem: Text {
        leftPadding: Theme.spacingMedium
        rightPadding: control.indicator.width + Theme.spacingMedium
        text: control.displayText
        textFormat: Text.PlainText
        font: control.font
        color: Theme.textPrimary
        opacity: control.enabled ? 1.0 : 0.6
        verticalAlignment: Text.AlignVCenter
        wrapMode: Text.WordWrap
    }

    indicator: AppIcon {
        x: control.width - width - Theme.spacingMedium
        y: (control.height - height) / 2
        width: 16
        height: 16
        name: "chevron"
        rotation: control.popup.visible ? -90 : 90
        color: Theme.textSecondary
    }

    popup: Popup {
        y: control.height + 4
        width: control.width
        implicitHeight: Math.min(contentItem.implicitHeight + topPadding + bottomPadding, 320)
        padding: 4

        contentItem: ListView {
            clip: true
            implicitHeight: contentHeight
            model: control.popup.visible ? control.delegateModel : null
            currentIndex: control.highlightedIndex
        }

        background: Rectangle {
            radius: Theme.radiusMedium
            color: Theme.surface
            border.width: 1
            border.color: Theme.outline
        }
    }
}
