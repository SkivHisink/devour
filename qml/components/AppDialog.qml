import QtQuick
import QtQuick.Controls.Basic
import Devour

// A dialog in the app's style: rounded surface and pill buttons for its
// standard buttons (the Basic style draws them as square boxes). Geometry
// stays with each use.
Dialog {
    id: dialog

    padding: Theme.spacingMedium
    topPadding: Theme.spacingSmall

    // Qt's platform button catalog is not bundled in every Android kit.
    // These labels use the application's reviewed language catalog.
    function translateStandardButtons() {
        if (!Theme.mobilePlatform) return
        const labels = [
            {button: Dialog.Close, label: qsTr("Close")},
            {button: Dialog.Cancel, label: qsTr("Cancel")},
            {button: Dialog.Ok, label: qsTr("OK")},
            {button: Dialog.Yes, label: qsTr("Yes")},
            {button: Dialog.No, label: qsTr("No")}
        ]
        for (const label of labels) {
            const button = dialogButtons.standardButton(label.button)
            if (button) button.text = label.label
        }
    }
    Connections {
        target: dialog
        function onOpened() { dialog.translateStandardButtons() }
    }

    background: Rectangle {
        radius: Theme.radiusLarge
        color: Theme.surface
        border.width: 1
        border.color: Theme.outline
    }

    header: Label {
        visible: dialog.title.length > 0
        text: dialog.title
        leftPadding: Theme.spacingMedium
        rightPadding: Theme.spacingMedium
        topPadding: Theme.spacingMedium
        bottomPadding: Theme.spacingTiny
        color: Theme.textPrimary
        font.pixelSize: Theme.fontSubtitle
        font.bold: true
        wrapMode: Text.WordWrap
    }

    footer: DialogButtonBox {
        id: dialogButtons
        visible: count > 0
        alignment: Qt.AlignRight
        spacing: Theme.spacingSmall
        padding: Theme.spacingMedium
        topPadding: Theme.spacingSmall

        background: Item {}

        delegate: AppButton {
            highlighted: DialogButtonBox.buttonRole === DialogButtonBox.AcceptRole
                || DialogButtonBox.buttonRole === DialogButtonBox.YesRole
        }
    }
}
