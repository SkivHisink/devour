import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// One settings row: title, explanation, an optional trailing control, and an
// optional disclosure area. Replaces the four hand-rolled card blocks that
// previously duplicated the same Rectangle/RowLayout/Label structure.
Rectangle {
    id: card

    property string title: ""
    property string subtitle: ""

    // Highlight the border when the setting deviates from its default.
    property bool accented: false

    // Trailing control: at most one of these is shown.
    property bool toggleVisible: false
    property bool toggleChecked: false
    property bool toggleEnabled: true
    property string toggleOnText: qsTr("PINNED")
    property string toggleOffText: qsTr("AUTO")

    property string actionText: ""
    property bool actionEnabled: true

    // Extra content revealed under the header (combo boxes, hints, ...).
    default property alias disclosure: disclosureColumn.data

    signal toggled(bool checked)
    signal actionClicked()

    Layout.fillWidth: true
    implicitHeight: layout.implicitHeight + Theme.spacingMedium * 2
    radius: Theme.radiusMedium
    color: Theme.surfaceElevated
    border.width: 1
    border.color: accented ? Theme.primary : Theme.outline

    Behavior on border.color {
        ColorAnimation {
            duration: Theme.durationFast
        }
    }

    ColumnLayout {
        id: layout

        anchors.left: parent.left
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        anchors.margins: Theme.spacingMedium
        spacing: Theme.spacingSmall

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.spacingMedium

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 2

                Label {
                    Layout.fillWidth: true
                    text: card.title
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontLabel
                    font.bold: true
                    wrapMode: Text.WordWrap
                }

                Label {
                    Layout.fillWidth: true
                    visible: card.subtitle.length > 0
                    text: card.subtitle
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    wrapMode: Text.WordWrap
                }
            }

            AppSwitch {
                visible: card.toggleVisible
                checked: card.toggleChecked
                enabled: card.toggleEnabled
                text: checked ? card.toggleOnText : card.toggleOffText
                Accessible.name: card.title
                onToggled: card.toggled(checked)
            }

            AppButton {
                visible: card.actionText.length > 0
                enabled: card.actionEnabled
                text: card.actionText
                Accessible.name: card.title
                onClicked: card.actionClicked()
            }
        }

        ColumnLayout {
            id: disclosureColumn

            Layout.fillWidth: true
            spacing: Theme.spacingSmall
        }
    }
}
