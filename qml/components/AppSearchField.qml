pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import Devour

TextField {
    id: field

    readonly property var terms: {
        const query = fold(text).trim()
        return query.length > 0 ? query.split(/\s+/) : []
    }

    function fold(value: string): string {
        return value.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase()
    }

    function matches(values: var): bool {
        if (terms.length === 0) return true
        const searchable = fold(values.join(" "))
        return terms.every(term => searchable.includes(term))
    }


    color: Theme.textPrimary
    placeholderTextColor: Theme.textSecondary
    selectionColor: Theme.primary
    selectedTextColor: Theme.background
    font.pixelSize: Theme.fontLabel
    leftPadding: Theme.controlHeight
    rightPadding: clearButton.visible ? Theme.controlHeight : Theme.spacingMedium
    Accessible.name: placeholderText
    Keys.onEscapePressed: event => {
        event.accepted = field.text.length > 0
        if (event.accepted) field.clear()
    }

    background: Rectangle {
        implicitHeight: Theme.controlHeight
        radius: height / 2
        color: Theme.surfaceElevated
        border.width: 1
        border.color: field.activeFocus ? Theme.primary : Theme.outline
    }

    AppIcon {
        anchors.left: parent.left
        anchors.leftMargin: Theme.spacingMedium
        anchors.verticalCenter: parent.verticalCenter
        width: 18
        height: 18
        name: "search"
        color: Theme.textSecondary
    }

    AbstractButton {
        id: clearButton
        objectName: "clearSearchButton"
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        width: Theme.controlHeight
        height: parent.height
        visible: field.text.length > 0
        hoverEnabled: true
        Accessible.name: qsTr("Clear search")
        onClicked: {
            field.clear()
            field.forceActiveFocus()
        }

        contentItem: AppIcon {
            name: "close"
            color: clearButton.hovered ? Theme.textPrimary : Theme.textSecondary
        }
        padding: Theme.spacingSmall
    }
}
