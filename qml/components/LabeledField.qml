import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Labelled single-line input with an inline validity rule. Used by the
// bring-your-own-server form so every protocol field is typed and checked
// rather than pasted as free-form configuration text.
ColumnLayout {
    id: field

    property string label: ""
    property string placeholder: ""
    property bool required: true
    property string hint: ""

    // Predicate applied to the trimmed value. The default accepts anything;
    // emptiness is handled by `required`.
    property var rule: function(value) {
        return true
    }

    property alias text: input.text
    property alias echoMode: input.echoMode
    property alias inputMethodHints: input.inputMethodHints

    readonly property string value: input.text.trim()
    readonly property bool filled: value.length > 0
    // `rule` is intentionally an assignable callback supplied by each field
    // instance; a fixed QML method cannot provide that component API.
    // qmllint disable use-proper-function
    readonly property bool valid:
        (!required && !filled) || (filled && rule(value))
    // qmllint enable use-proper-function

    // Only complain once the user has typed something.
    readonly property bool showsError: filled && !valid

    function clear() {
        input.clear()
    }

    Layout.fillWidth: true
    spacing: Theme.spacingTiny

    Label {
        Layout.fillWidth: true
        text: field.required
            ? field.label
            : field.label + qsTr(" (OPTIONAL)")
        color: Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        font.bold: true
        wrapMode: Theme.mobilePlatform ? Text.Wrap : Text.NoWrap
    }

    TextField {
        id: input

        Layout.fillWidth: true
        placeholderText: field.placeholder
        Binding { target: input; property: "color"; value: Theme.textPrimary; when: Theme.mobilePlatform }
        Binding { target: input; property: "placeholderTextColor"; value: Theme.textSecondary; when: Theme.mobilePlatform }
        Binding { target: input; property: "selectionColor"; value: Theme.primary; when: Theme.mobilePlatform }
        Binding { target: input; property: "selectedTextColor"; value: Theme.background; when: Theme.mobilePlatform }
        Binding { target: input; property: "font.pixelSize"; value: Theme.fontBody; when: Theme.mobilePlatform }
        Binding { target: input; property: "padding"; value: Theme.spacingSmall; when: Theme.mobilePlatform }
        Accessible.name: field.label

        background: Rectangle {
            implicitHeight: Theme.controlHeight
            radius: Theme.radiusSmall
            color: Theme.surfaceElevated
            border.width: 1
            border.color: field.showsError
                ? Theme.danger
                : input.activeFocus
                  ? Theme.primary
                  : Theme.outline
        }
    }

    Label {
        Layout.fillWidth: true
        visible: field.hint.length > 0 || field.showsError
        text: field.showsError ? qsTr("Invalid value") : field.hint
        color: field.showsError ? Theme.danger : Theme.textSecondary
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.WordWrap
    }
}
